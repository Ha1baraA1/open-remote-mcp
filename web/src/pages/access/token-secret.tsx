import { useMemo, useState } from 'react';
import { Link } from 'react-router';

import { CodeBlock, GuideTabs, SecretClaim } from '@/components/credentials/secret-claim';
import { buttonClassName } from '@/components/ui/button';
import { useI18n } from '@/lib/i18n';

type PATSecret = {
  name: string;
  token: string;
  mcpUrl: string;
  envSnippet: string;
  curlExample: string;
  mcpClientConfig: string;
};

type UsageTab = 'curl' | 'powershell' | 'mcp' | 'env';

function UsageExamples({ secret, onSaved }: { secret: PATSecret; onSaved: () => void }) {
  const { t, tRich } = useI18n();
  const [tab, setTab] = useState<UsageTab>('curl');
  const envVar = <code>REMOTE_MCP_TOKEN</code>;

  const usageTabs = useMemo(() => [
    { id: 'curl' as const, label: t('tokens.usageTabCurl') },
    { id: 'powershell' as const, label: t('tokens.usageTabPowerShell') },
    { id: 'mcp' as const, label: t('tokens.usageTabMcp') },
    { id: 'env' as const, label: t('tokens.usageTabEnv') },
  ], [t]);

  const mcpUrl = secret.mcpUrl;
  const psEnvSnippet = `$env:REMOTE_MCP_TOKEN = '${secret.token.replaceAll("'", "''")}'`;
  const psExample = [
    `Invoke-RestMethod -Method Post -Uri "${mcpUrl}" \``,
    `  -Headers @{ Authorization = "Bearer $env:REMOTE_MCP_TOKEN"; Accept = "application/json, text/event-stream" } \``,
    `  -ContentType "application/json" \``,
    `  -Body '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'`,
  ].join('\n');

  return (
    <details className="disclosure token-usage">
      <summary>{t('tokens.usageGuideTitle')}</summary>
      <GuideTabs group="usage" label={t('tokens.usageGuideTitle')} tabs={usageTabs} value={tab} onChange={setTab} />
      {usageTabs.map(({ id }) => (
        <div key={id} id={`usage-panel-${id}`} role="tabpanel" aria-labelledby={`usage-tab-${id}`} hidden={tab !== id}>
          {tab === id && id === 'curl' && <>
            <div className="setup-step">
              <p className="hint">{tRich('tokens.usageEnvStepHint', { env: envVar })}</p>
              <CodeBlock content={secret.envSnippet} label="REMOTE_MCP_TOKEN" onCopied={onSaved} />
            </div>
            <div className="setup-step">
              <p className="hint">{t('tokens.usageCurlHint')}</p>
              <CodeBlock content={secret.curlExample} label={t('tokens.usageTabCurl')} />
            </div>
          </>}
          {tab === id && id === 'powershell' && <>
            <div className="setup-step">
              <p className="hint">{tRich('tokens.usagePsEnvStepHint', { env: envVar })}</p>
              <CodeBlock content={psEnvSnippet} label="REMOTE_MCP_TOKEN" onCopied={onSaved} />
            </div>
            <div className="setup-step">
              <p className="hint">{t('tokens.usagePsHint')}</p>
              <CodeBlock content={psExample} label={t('tokens.usageTabPowerShell')} />
            </div>
          </>}
          {tab === id && id === 'mcp' && <>
            <div className="setup-step">
              <p className="hint">{tRich('tokens.usageEnvStepHint', { env: envVar })}</p>
              <CodeBlock content={secret.envSnippet} label="REMOTE_MCP_TOKEN" onCopied={onSaved} />
            </div>
            <div className="setup-step">
              <p className="hint">
                {tRich('tokens.usageMcpHint', { env: envVar, ref: <code>{'${REMOTE_MCP_TOKEN}'}</code> })}
              </p>
              <CodeBlock content={secret.mcpClientConfig} label={t('tokens.usageTabMcp')} />
            </div>
          </>}
          {tab === id && id === 'env' && (
            <div className="setup-step">
              <p className="hint">{t('tokens.usageEnvHint')}</p>
              <CodeBlock content={secret.envSnippet} label="REMOTE_MCP_TOKEN" onCopied={onSaved} />
            </div>
          )}
        </div>
      ))}
    </details>
  );
}

export function TokenSecretPage() {
  const { t } = useI18n();
  return (
    <SecretClaim<PATSecret> kind="token" heading={secret => t('tokens.secretHeading', { name: secret.name })}>
      {(secret, _noticeCode, markSaved) => <>
        <UsageExamples secret={secret} onSaved={markSaved} />
        <div className="actions actions-end">
          <Link className={buttonClassName()} to="/tokens">{t('tokens.backToTokens')}</Link>
        </div>
      </>}
    </SecretClaim>
  );
}
