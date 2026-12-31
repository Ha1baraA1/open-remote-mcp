import { ArrowLeft, Cog, Download, FileText, KeyRound } from 'lucide-react';
import { lazy, Suspense, useState } from 'react';
import { Link } from 'react-router';

import { CodeBlock, GuideTabs, SecretClaim } from '@/components/credentials/secret-claim';
import { useToast } from '@/components/overlays/toast';
import { Button, buttonClassName } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { RefreshButton } from '@/components/ui/refresh-button';
import { usePendingAction } from '@/hooks/use-pending-action';
import { apiGetBlob } from '@/lib/api';
import { deviceKey, getDeviceStatus, useDeviceInventory, type Device } from '@/lib/device-status';
import { useI18n } from '@/lib/i18n';

const ContextEditorDialog = lazy(() =>
  import('./context-editor-dialog').then(mod => ({ default: mod.ContextEditorDialog })),
);

type DeviceSecret = {
  deviceId: string;
  token: string;
  environment: string;
  config: string;
};

type PlatformTab = 'linux' | 'darwin' | 'windows' | 'termux';

const WINDOWS_INSTALL = 'pwsh -File .\\Install-AgentTask.ps1';
const DARWIN_INSTALL = 'zsh install.sh';
const UNIX_INSTALL = 'bash install.sh';
const DEFAULT_WORKSPACE_PLACEHOLDER = '"/home/CHANGE_ME/dev"';

export function installCommandForPlatform(platform: PlatformTab): string {
  if (platform === 'windows') return WINDOWS_INSTALL;
  if (platform === 'darwin') return DARWIN_INSTALL;
  return UNIX_INSTALL;
}

export function installerEndpointForPlatform(platform: PlatformTab): string {
  if (platform === 'windows') return '/api/agent/installers/windows';
  if (platform === 'darwin') return '/api/agent/installers/darwin';
  return '/api/agent/installers/linux';
}

function triggerBlobDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function inferDevicePlatformTab(device: Device | undefined): PlatformTab | undefined {
  if (!device) return undefined;
  const variant = device.agent?.variant?.toLowerCase() ?? '';
  const os = device.agent?.os?.toLowerCase() ?? '';
  const platform = device.platform.toLowerCase();
  if (variant === 'termux' || os === 'android' || platform.includes('termux') || platform.includes('android')) {
    return 'termux';
  }
  if (os === 'darwin' || platform.includes('darwin') || platform.includes('mac')) {
    return 'darwin';
  }
  if (os === 'windows' || platform.includes('windows')) {
    return 'windows';
  }
  if (os === 'linux' || platform.includes('linux')) {
    return 'linux';
  }
  return undefined;
}

export function formatPlatformConfig(rawConfig: string, platform: PlatformTab): string {
  if (platform === 'darwin') {
    return rawConfig.replace(DEFAULT_WORKSPACE_PLACEHOLDER, JSON.stringify('/Users/CHANGE_ME/dev'));
  }
  if (platform === 'windows') {
    return rawConfig.replace(DEFAULT_WORKSPACE_PLACEHOLDER, JSON.stringify('C:\\Users\\CHANGE_ME\\workspace'));
  }
  if (platform === 'termux') {
    return rawConfig.replace(DEFAULT_WORKSPACE_PLACEHOLDER, JSON.stringify('/data/data/com.termux/files/home/workspace'));
  }
  return rawConfig;
}

function AdvancedInstall({
  platform,
  environmentSnippet,
  onSaved,
}: {
  platform: PlatformTab;
  environmentSnippet: string;
  onSaved: () => void;
}) {
  const { t } = useI18n();
  const windows = platform === 'windows';
  const install = installCommandForPlatform(platform);
  const versioned = install + (windows ? ' -Version vX.Y.Z' : ' --version vX.Y.Z');
  const unattended = install + (windows
    ? ' -NonInteractive -Config .\\agent.json -TokenFile .\\device-token.txt'
    : ' --non-interactive --config ./agent.json --token-file ./device-token.txt');
  const offline = install + (windows
    ? ' -PackagePath .\\agent.zip -ExpectedSha256 TRUSTED_SHA256 -InstallDir "$env:LOCALAPPDATA\\ha1bara-remote-mcp"'
    : ' --binary ./agent');

  return (
    <details>
      <summary>{t('secret.advancedInstall')}</summary>
      <div className="setup-step" key={platform}>
        <p className="hint">{t('secret.versionedInstallHint')}</p>
        <CodeBlock content={versioned} label={t('secret.versionedInstall')} />
        <p className="hint">{t('secret.unattendedInstallHint')}</p>
        <CodeBlock content={unattended} label={t('secret.unattendedInstall')} />
        {!windows && (
          <>
            <p className="hint">{t('secret.environmentHint')}</p>
            <CodeBlock content={environmentSnippet} label={t('secret.environmentSnippet')} onCopied={onSaved} />
          </>
        )}
        <p className="hint">{t(windows ? 'secret.windowsOfflineHint' : 'secret.unixOfflineHint')}</p>
        <CodeBlock content={offline} label={t('secret.offlineInstall')} />
      </div>
    </details>
  );
}

function InstallerDownload({ platform, filename }: { platform: PlatformTab; filename: string }) {
  const { t, translateError } = useI18n();
  const { notify } = useToast();
  const { pending: downloading, run } = usePendingAction();

  function download() {
    void run(async () => {
      try {
        const blob = await apiGetBlob(installerEndpointForPlatform(platform));
        triggerBlobDownload(blob, filename);
      } catch (err) {
        notify({ tone: 'error', text: translateError(err, 'secret.installerDownloadFailed') });
      }
    });
  }

  return (
    <Button disabled={downloading} onClick={download}>
      <Download className="icon" aria-hidden="true" />
      {t('secret.downloadInstaller', { filename })}
    </Button>
  );
}

function ConfigDownload({ content }: { content: string }) {
  const { t } = useI18n();

  function download() {
    triggerBlobDownload(new Blob([content + '\n'], { type: 'application/json' }), 'agent.json');
  }

  return (
    <Button onClick={download}>
      <Download className="icon" aria-hidden="true" />
      {t('secret.downloadConfig')}
    </Button>
  );
}

const PLATFORM_TABS: { id: PlatformTab; label: string }[] = [
  { id: 'linux', label: 'Linux (systemd)' },
  { id: 'darwin', label: 'macOS (launchd)' },
  { id: 'windows', label: 'Windows (PowerShell 7)' },
  { id: 'termux', label: 'Android (Termux)' },
];

export function SetupGuide({
  secret,
  defaultPlatform,
  installerAvailable,
  rotation,
  onSaved,
}: {
  secret: DeviceSecret;
  defaultPlatform?: PlatformTab;
  installerAvailable?: boolean;
  rotation: boolean;
  onSaved: () => void;
}) {
  const { t, tRich } = useI18n();
  const [selectedPlatform, setSelectedPlatform] = useState<PlatformTab | null>(null);
  const platform = selectedPlatform ?? defaultPlatform ?? 'linux';

  const windows = platform === 'windows';
  const install = installCommandForPlatform(platform);
  const config = formatPlatformConfig(secret.config, platform);
  const filename = windows ? 'Install-AgentTask.ps1' : 'install.sh';
  const environmentSnippet = secret.environment.trimEnd();
  const requirementKey = windows
    ? 'secret.windowsInstallRequirement'
    : platform === 'darwin'
      ? 'secret.darwinInstallRequirement'
      : platform === 'termux'
        ? 'secret.termuxInstallRequirement'
        : 'secret.unixInstallRequirement';
  const promptsKey = windows
    ? 'secret.windowsInstallPrompts'
    : platform === 'darwin'
      ? 'secret.darwinInstallPrompts'
      : 'secret.unixInstallPrompts';

  return (
    <section className="card">
      <div className="card-heading">
        <h2>{t('secret.setupGuideTitle')}</h2>
        <GuideTabs group="setup" label={t('secret.targetPlatformAria')} tabs={PLATFORM_TABS} value={platform} onChange={setSelectedPlatform} />
      </div>

      <div
        id="setup-panel"
        role="tabpanel"
        aria-labelledby={`setup-tab-${platform}`}
      >
        <div className="setup-step">
          <p className="hint">
            {tRich('secret.installDownloadsHint', {
              installer: <code>{filename}</code>,
              config: <code>agent.json</code>,
            })}
          </p>
          <div className="actions">
            {installerAvailable && <InstallerDownload platform={platform} filename={filename} />}
            <ConfigDownload content={config} />
          </div>
          {installerAvailable === false && <Notice warning>{t('secret.installerUnavailable')}</Notice>}
        </div>
        {installerAvailable && (
          <div className="setup-step">
            <p className="hint">{t(requirementKey)}</p>
            <CodeBlock key={platform} content={install} label={t('secret.interactiveInstall')} />
            <p className="hint">{t(promptsKey)}</p>
          </div>
        )}
        {rotation && (
          <div className="setup-step">
            <p className="hint">{t(windows ? 'secret.windowsRotateHint' : 'secret.unixRotateHint')}</p>
            <CodeBlock key={platform} content={windows ? WINDOWS_INSTALL + ' -SetToken' : install + ' --set-token'} label={t('secret.rotateInstall')} />
          </div>
        )}
        <div className="setup-step">
          <AdvancedInstall platform={platform} environmentSnippet={environmentSnippet} onSaved={onSaved} />
        </div>
      </div>

      <div className="actions card-actions">
        <Link className={buttonClassName('primary')} to="/devices">
          <ArrowLeft className="icon" aria-hidden="true" />{t('secret.backToDevices')}
        </Link>
      </div>
    </section>
  );
}

function DeviceSetup({ secret, rotation, onSaved }: { secret: DeviceSecret; rotation: boolean; onSaved: () => void }) {
  const { t, translateError } = useI18n();
  const inventory = useDeviceInventory();
  const device = inventory.data?.devices.find(row => row.id === secret.deviceId);
  const currentKey = device ? deviceKey(device) : null;
  const status = device && getDeviceStatus(device);
  const hostEnv = device?.online ? device.hostEnv : undefined;
  const [contextDeviceKey, setContextDeviceKey] = useState<string | null>(null);

  return (
    <>
      <section className="card">
        <div className="card-heading">
          <h2>{t('secret.connectionTitle')}</h2>
          <RefreshButton loading={inventory.isFetching} label={t('common.refresh')} onClick={() => void inventory.refetch()} />
        </div>
        <div className="stack" aria-live="polite">
          {inventory.isError && <p className="hint">{translateError(inventory.error, 'secret.statusUnavailable')}</p>}
          {status && <span className={`badge${status.tone ? ` ${status.tone}` : ''}`}>{t(status.label)}</span>}
          {!status && !inventory.isError && <p className="hint">
            {inventory.isPending ? t('common.loading') : t('secret.deviceUnavailable')}
          </p>}
          {hostEnv && (
            <dl className="facts">
              {hostEnv.hostname && <><dt>{t('secret.hostname')}</dt><dd>{hostEnv.hostname}</dd></>}
              <dt>{t('secret.osUser')}</dt><dd>{hostEnv.osUser}</dd>
            </dl>
          )}
          {device?.online && (
            <div className="stack">
              <p className="hint">{t('secret.onlineNextHint')}</p>
              <div className="actions">
                <Link className={buttonClassName()} to={`/devices/config/${encodeURIComponent(device.id)}`}
                  state={{ deviceGeneration: device.generation }}>
                  <Cog className="icon" aria-hidden="true" />{t('secret.nextConfig')}
                </Link>
                <Button aria-haspopup="dialog" onClick={() => setContextDeviceKey(currentKey)}>
                  <FileText className="icon" aria-hidden="true" />{t('secret.nextContext')}
                </Button>
                <Link className={buttonClassName()} to="/grants">
                  <KeyRound className="icon" aria-hidden="true" />{t('secret.nextGrants')}
                </Link>
              </div>
            </div>
          )}
        </div>
      </section>
      <SetupGuide
        secret={secret}
        defaultPlatform={inferDevicePlatformTab(device)}
        installerAvailable={inventory.data?.installerDownloadAvailable}
        rotation={rotation}
        onSaved={onSaved}
      />
      {device && currentKey !== null && contextDeviceKey === currentKey && (
        <Suspense fallback={null}>
          <ContextEditorDialog key={currentKey} mode="device" device={device} onClose={() => setContextDeviceKey(null)} />
        </Suspense>
      )}
    </>
  );
}

export function SecretPage() {
  const { t } = useI18n();
  return (
    <SecretClaim<DeviceSecret> kind="device" heading={secret => t('secret.newTokenFor', { id: secret.deviceId })}>
      {(secret, noticeCode, markSaved) => (
        <DeviceSetup secret={secret} rotation={noticeCode === 'token_rotated'} onSaved={markSaved} />
      )}
    </SecretClaim>
  );
}
