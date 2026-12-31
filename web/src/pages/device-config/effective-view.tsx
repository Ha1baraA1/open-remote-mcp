import { formatPlatform } from '@/lib/device-status';
import { useI18n } from '@/lib/i18n';
import type { FileRestrictions, Overview, Reported } from './types';

function CodeList({ items }: { items: string[] | null }) {
  if (!items?.length) return <>—</>;
  return <ul className="config-list">{items.map(item => <li key={item}><code>{item}</code></li>)}</ul>;
}

function FileRules({ rules }: { rules: FileRestrictions }) {
  const { t } = useI18n();
  return (
    <>
      <dt>{t('deviceConfig.field.denyNames')}</dt><dd><CodeList items={rules.deny_names} /></dd>
      <dt>{t('deviceConfig.field.denyPaths')}</dt><dd><CodeList items={rules.deny_paths} /></dd>
      <dt>{t('deviceConfig.field.readonlyPaths')}</dt><dd><CodeList items={rules.readonly_paths} /></dd>
    </>
  );
}

export function ConfigSummary({ config }: { config: Reported }) {
  const { t } = useI18n();
  const env = Object.entries(config.terminal.env);
  return (
    <>
      <section className="card">
        <h3>{t('deviceConfig.group.files')}</h3>
        <dl className="facts">
          <dt>{t('deviceConfig.field.workspace')}</dt><dd><code>{config.workspace}</code></dd>
          <dt>{t('deviceConfig.field.allowedRoots')}</dt>
          <dd>{config.files.allowed_roots?.length ? <CodeList items={config.files.allowed_roots} /> : t('deviceConfig.workspaceOnly')}</dd>
          <FileRules rules={config.files} />
        </dl>
      </section>
      <section className="card">
        <h3>{t('deviceConfig.group.search')}</h3>
        <dl className="facts">
          <dt>{t('deviceConfig.engine')}</dt><dd>{config.search.engine || 'auto'}</dd>
          <dt>{t('deviceConfig.field.search')}</dt>
          <dd>{t('deviceConfig.ignoreCounts', {
            files: config.search.ignore_files?.length ?? 0, rules: config.search.ignore_rules?.length ?? 0,
          })}</dd>
        </dl>
      </section>
      <section className="card">
        <h3>{t('deviceConfig.group.terminal')}</h3>
        {env.length > 0 && <p className="hint">{t('deviceConfig.effectiveHint')}</p>}
        <dl className="facts">
          <dt>{t('deviceConfig.field.shell')}</dt><dd>{config.terminal.shell ? <code>{config.terminal.shell}</code> : t('deviceConfig.shellAuto')}</dd>
          <dt>{t('deviceConfig.field.loginEnv')}</dt><dd>{t(config.terminal.login_env ? 'deviceConfig.on' : 'deviceConfig.off')}</dd>
          <dt>{t('deviceConfig.field.env')}</dt>
          <dd>{env.length ? <ul className="config-list">{env.map(([name, value]) => <li key={name}>
            <code>{name}</code> · {value.ref ? <code>{value.ref}</code> : t('deviceConfig.secretSet')}
          </li>)}</ul> : '—'}</dd>
        </dl>
      </section>
    </>
  );
}

export function HostConstraints({ overview }: { overview: Overview }) {
  const { t } = useI18n();
  const { localRestrictions, isolatedPaths } = overview;
  return (
    <>
      {localRestrictions && <section className="card">
        <h3>{t('deviceConfig.localRestrictions')}</h3>
        <dl className="facts">
          <dt>{t('deviceConfig.restrict.boundaries')}</dt><dd><CodeList items={localRestrictions.root_boundaries} /></dd>
          <FileRules rules={localRestrictions} />
          <dt>{t('deviceConfig.restrict.denyTools')}</dt><dd><CodeList items={localRestrictions.deny_tools} /></dd>
          <dt>{t('deviceConfig.restrict.shells')}</dt><dd><CodeList items={localRestrictions.shells} /></dd>
        </dl>
      </section>}
      {isolatedPaths.length > 0 && <section className="card">
        <h3>{t('deviceConfig.isolatedPaths')}</h3>
        <CodeList items={isolatedPaths} />
      </section>}
    </>
  );
}

export function EffectiveView({ overview, audit }: { overview: Overview; audit: boolean }) {
  const { t } = useI18n();
  return (
    <>
      {overview.reported && <ConfigSummary config={overview.reported} />}
      <HostConstraints overview={overview} />
      <section className="card">
        <h3>{t('deviceConfig.connection')}</h3>
        <dl className="facts">
          <dt>{t('deviceConfig.connection.deviceId')}</dt><dd><code>{overview.deviceId}</code></dd>
          {overview.platform && <><dt>{t('deviceConfig.connection.platform')}</dt><dd>{formatPlatform(overview.platform)}</dd></>}
          {!audit && <><dt>{t('deviceConfig.connection.credential')}</dt><dd>{t('deviceConfig.secretSet')}</dd></>}
        </dl>
      </section>
    </>
  );
}
