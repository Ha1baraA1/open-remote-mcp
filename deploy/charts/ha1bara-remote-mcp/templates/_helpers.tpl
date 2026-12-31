{{- define "remote-mcp.fullname" -}}
{{- $name := default .Release.Name .Values.fullnameOverride -}}
{{- if gt (len $name) 47 -}}
{{- fail "release name is too long; set fullnameOverride to at most 47 characters" -}}
{{- end -}}
{{- $name -}}
{{- end -}}

{{- define "remote-mcp.selectorLabels" -}}
app: {{ include "remote-mcp.fullname" . }}-hub
{{- end -}}

{{- define "remote-mcp.labels" -}}
{{ include "remote-mcp.selectorLabels" . }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" | quote }}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/component: hub
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "remote-mcp.image" -}}
{{- if kindIs "string" .Values.image -}}
{{- .Values.image -}}
{{- else if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (required "set image.tag or image.digest to an explicit Hub image version" .Values.image.tag) -}}
{{- end -}}
{{- end -}}

{{- define "remote-mcp.hostname" -}}
{{- $host := regexReplaceAll ":[0-9]+$" ((urlParse .).host | lower) "" -}}
{{- if or (not (regexMatch "^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$" $host)) (regexMatch "^[0-9]+(\\.[0-9]+)+$" $host) -}}
{{- fail "Gateway API Routes require a DNS hostname in the corresponding Hub origin" -}}
{{- end -}}
{{- $host -}}
{{- end -}}

{{- define "remote-mcp.route" -}}
{{- $route := index .root.Values.routes .listener -}}
{{- if $route.enabled }}
{{- $name := printf "%s-%s" (include "remote-mcp.fullname" .root) .listener }}
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: {{ $name }}
  namespace: {{ .root.Release.Namespace | quote }}
  labels:
    {{- mergeOverwrite (deepCopy $route.labels) (include "remote-mcp.labels" .root | fromYaml) | toYaml | nindent 4 }}
  {{- with $route.annotations }}
  annotations:
    {{- toYaml . | nindent 4 }}
  {{- end }}
spec:
  parentRefs:
    {{- toYaml $route.parentRefs | nindent 4 }}
  hostnames:
    - {{ include "remote-mcp.hostname" .origin | quote }}
  rules:
    - matches:
        {{- .matches | nindent 8 }}
      backendRefs:
        - name: {{ $name }}
          port: {{ .port }}
      # MCP and GET /api/events use long-lived SSE. Keep buffering and compression disabled.
      timeouts:
        request: 0s
        backendRequest: 0s
{{- end -}}
{{- end -}}

{{- define "remote-mcp.validate" -}}
{{- $_ := required "set existingSecret to a Secret in the release namespace" .Values.existingSecret -}}
{{- $_ := required "set hub.config.public_url to the public HTTPS origin" .Values.hub.config.public_url -}}
{{- $_ := required "set hub.config.console_origin to the Console HTTPS origin" .Values.hub.config.console_origin -}}
{{- if hasKey .Values.podAnnotations "checksum/config" -}}
{{- fail "podAnnotations.checksum/config is reserved for automatic configuration rollouts" -}}
{{- end -}}
{{- if .Values.routes.agent.enabled -}}
{{- if not (regexMatch "^wss://[^/?#@\\s]+/agent/connect$" (default "" .Values.hub.config.agent_ws_url)) -}}
{{- fail "routes.agent.enabled requires hub.config.agent_ws_url to be a wss://<dns-host>/agent/connect URL" -}}
{{- end -}}
{{- $_ := include "remote-mcp.hostname" .Values.hub.config.agent_ws_url -}}
{{- if and .Values.networkPolicy.enabled (empty .Values.networkPolicy.ingress.agent) -}}
{{- fail "routes.agent.enabled with networkPolicy.enabled requires networkPolicy.ingress.agent peers" -}}
{{- end -}}
{{- end -}}
{{- $proxy := eq .Values.hub.config.console_auth.mode "proxy_header" -}}
{{- $authelia := .Values.consoleAuth.authelia.enabled -}}
{{- $external := ne .Values.consoleAuth.existingSecurityPolicy "" -}}
{{- $externalProxy := .Values.consoleAuth.externalProxy -}}
{{- $policyChoices := 0 -}}
{{- if $authelia -}}{{- $policyChoices = add1 $policyChoices -}}{{- end -}}
{{- if $external -}}{{- $policyChoices = add1 $policyChoices -}}{{- end -}}
{{- if $externalProxy -}}{{- $policyChoices = add1 $policyChoices -}}{{- end -}}
{{- if gt $policyChoices 1 -}}
{{- fail "choose only one of consoleAuth.authelia, consoleAuth.existingSecurityPolicy, or consoleAuth.externalProxy" -}}
{{- end -}}
{{- if and (or $authelia $external) (not (and $proxy .Values.routes.console.enabled)) -}}
{{- fail "consoleAuth policies require proxy_header mode and routes.console.enabled" -}}
{{- end -}}
{{- if and $externalProxy (not $proxy) -}}
{{- fail "consoleAuth.externalProxy requires proxy_header mode" -}}
{{- end -}}
{{- if $authelia -}}
{{- $_ := required "set consoleAuth.authelia.service.name" .Values.consoleAuth.authelia.service.name -}}
{{- $header := default "Remote-User" (get (default dict .Values.hub.config.console_auth.proxy_header) "header") -}}
{{- if ne $header "Remote-User" -}}
{{- fail "Authelia integration requires hub.config.console_auth.proxy_header.header=Remote-User" -}}
{{- end -}}
{{- end -}}
{{- if $proxy -}}
{{- if empty .Values.hub.config.trusted_proxy_cidrs -}}
{{- fail "proxy_header mode requires hub.config.trusted_proxy_cidrs" -}}
{{- end -}}
{{- if not .Values.networkPolicy.enabled -}}
{{- fail "proxy_header mode requires networkPolicy.enabled" -}}
{{- end -}}
{{- if empty .Values.networkPolicy.ingress.console -}}
{{- fail "proxy_header mode requires networkPolicy.ingress.console peers" -}}
{{- end -}}
{{- range $peer := .Values.networkPolicy.ingress.console -}}
{{- if or (hasKey $peer "ipBlock") (not (hasKey $peer "namespaceSelector")) (not (hasKey $peer "podSelector")) -}}
{{- fail "proxy_header Console peers must use both namespaceSelector and podSelector, without ipBlock" -}}
{{- end -}}
{{- if or (not (or $peer.namespaceSelector.matchLabels $peer.namespaceSelector.matchExpressions)) (not (or $peer.podSelector.matchLabels $peer.podSelector.matchExpressions)) -}}
{{- fail "proxy_header Console namespaceSelector and podSelector must both be nonempty" -}}
{{- end -}}
{{- end -}}
{{- if and .Values.routes.console.enabled (eq $policyChoices 0) -}}
{{- fail "proxy_header Console Route requires consoleAuth.authelia, consoleAuth.existingSecurityPolicy, or consoleAuth.externalProxy" -}}
{{- end -}}
{{- end -}}
{{- end -}}
