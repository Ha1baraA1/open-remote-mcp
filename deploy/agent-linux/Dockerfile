FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

RUN apk add --no-cache ca-certificates tmux \
    && addgroup -g 1000 agent \
    && adduser -D -u 1000 -G agent -s /bin/sh agent \
    && mkdir /work /var/lib/agent \
    && chown agent:agent /work /var/lib/agent
COPY --chmod=0555 agent /usr/local/bin/agent
COPY --chown=1000:1000 --chmod=0400 agent.json /var/lib/agent/agent.json
USER 1000:1000
ENV HOME=/home/agent
WORKDIR /work

# Read once after docker-init starts so neither it nor the image config holds the token.
CMD ["/bin/sh", "-ec", "IFS= read -r REMOTE_MCP_AGENT_TOKEN; export REMOTE_MCP_AGENT_TOKEN; exec agent -config /var/lib/agent/agent.json"]
