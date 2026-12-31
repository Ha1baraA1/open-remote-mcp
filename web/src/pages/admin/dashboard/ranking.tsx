import { ChevronRight } from 'lucide-react';
import { Fragment, useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router';

import { HelpTip } from '@/components/overlays/help-tip';
import { ModalDialog } from '@/components/overlays/modal-dialog';
import { useI18n } from '@/lib/i18n';
import { hasListEntry } from '@/lib/return-navigation';
import { DashboardPagination, overviewLimit, pageSize } from './pagination';

export const exceptions = ['platformFailure', 'executorTimeout', 'executorCancelled', 'unclassified', 'other'] as const;
const details = ['ok', 'nonzeroExit', ...exceptions, 'truncated'] as const;

export type Duration = {
  p95Ms?: number;
  p95UpperMs?: number;
  p95Overflow?: boolean;
  p95MaxBucketMs?: number;
};
export type ResultMetrics = Duration & Record<(typeof details)[number], number> & { calls: number };

type RankedGroup = ResultMetrics & { name: string; hub: boolean; exceptionCount: number };

export function DashboardRanking({ rows, byAuth, showP95, loadingRows, scope, p95Label, p95Hint, p95, children, heading, failure }: {
  rows: RankedGroup[];
  byAuth: boolean;
  showP95: boolean;
  loadingRows: number | undefined;
  scope: string;
  p95Label: string;
  p95Hint: string;
  p95: (duration: Duration) => string;
  children: ReactNode;
  heading: ReactNode;
  failure: ReactNode;
}) {
  const { t, locale } = useI18n();
  const numbers = new Intl.NumberFormat(locale);
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const location = useLocation();
  const [page, setPage] = useState(1);
  const dialog = useRef<HTMLDialogElement>(null);
  const count = rows.length;
  const title = t(byAuth ? 'dashboard.byAuth' : 'dashboard.compareTools');
  const column = t(byAuth ? 'grants.authMethod' : 'jobs.tool');
  const pages = Math.ceil(count / pageSize);
  const current = Math.min(page, pages);
  const open = !byAuth && params.get('tools') === 'all' && count > 0;
  const all = new URLSearchParams(params);
  all.set('tools', 'all');
  const placeholders = Array.from({ length: loadingRows ? Math.min(loadingRows, overviewLimit) : 0 }, (_, i) => i);
  const placeholder = <span className="dashboard-placeholder loading-delay" aria-hidden="true" />;
  const maxCalls = Math.max(0, ...rows.map(row => row.calls));
  const maxExceptions = Math.max(0, ...rows.map(row => row.exceptionCount));

  useLayoutEffect(() => {
    if (dialog.current) dialog.current.querySelector<HTMLElement>('.dashboard-detail-body')!.scrollTop = 0;
  }, [current]);

  function close() {
    if (hasListEntry(location)) {
      void navigate(-1);
      return;
    }
    const next = new URLSearchParams(params);
    next.delete('tools');
    setParams(next, { replace: true });
  }

  const table = (groups: RankedGroup[], labelledBy: string, timing: boolean) => (
    <>
      <div className="dashboard-table-scroll dashboard-tools-wide" role="region" aria-labelledby={labelledBy} tabIndex={0}>
        <table className="dashboard-table dashboard-tools-table">
          <thead><tr>
            <th scope="col">{column}</th>
            <th scope="col">{t('dashboard.calls')}</th>
            <th scope="col">{t('dashboard.ok')}</th>
            <th scope="col">{t('dashboard.nonzeroExit')}</th>
            <th scope="col">{t('dashboard.exceptions')}</th>
            <th scope="col">{t('dashboard.truncated')}</th>
            {timing && <th scope="col">
              <div className="dashboard-th-help">
                {p95Label}
                <HelpTip label={t('common.helpFor', { title: p95Label })} content={p95Hint} />
              </div>
            </th>}
          </tr></thead>
          <tbody>
            {placeholders.map(index => (
              <tr key={index} aria-hidden="true">
                <th>{placeholder}</th>
                {Array.from({ length: timing ? 6 : 5 }, (_, column) => <td key={column}>{placeholder}</td>)}
              </tr>
            ))}
            {groups.map(row => <tr key={row.name}>
              <th scope="row"><code>{row.name}</code>{row.hub && <span className="badge info">{t('execution.controlPlane')}</span>}</th>
              <td>
                <span className="dashboard-cell" aria-hidden="true" style={{ width: `${row.calls / maxCalls * 100}%` }} />
                {numbers.format(row.calls)}
              </td>
              <td>{numbers.format(row.ok)}</td>
              <td>{numbers.format(row.nonzeroExit)}</td>
              <td>
                {row.exceptionCount > 0 ? (
                  <div className="dashboard-breakdown">
                    <span className="dashboard-cell" aria-hidden="true" style={{ width: `${row.exceptionCount / maxExceptions * 100}%` }} />
                    <HelpTip label={`${row.name} · ${t('dashboard.exceptions')}`}
                      content={exceptions.filter(key => row[key] > 0)
                        .map(key => `${t(`dashboard.${key}`)} ${numbers.format(row[key])}`).join('\n')} />
                    {numbers.format(row.exceptionCount)}
                  </div>
                ) : '0'}
              </td>
              <td>{numbers.format(row.truncated)}</td>
              {timing && <td>{p95(row)}</td>}
            </tr>)}
          </tbody>
        </table>
      </div>
      <div className="dashboard-tools-compact">
        <div className="dashboard-compact-heading" aria-hidden="true">
          <span>{column}</span>
          <span>{t('dashboard.calls')}</span>
          <span>{t('dashboard.exceptionsShort')}</span>
          <span>{timing ? p95Label : t('dashboard.nonzeroExitShort')}</span>
        </div>
        {placeholders.map(index => (
          <div key={index} className="dashboard-placeholder-row" aria-hidden="true">
            {placeholder}{placeholder}{placeholder}{placeholder}
          </div>
        ))}
        {groups.map(row => <details className="disclosure" key={row.name}>
          <summary>
            <span className="dashboard-tool-name">
              <ChevronRight className="icon" aria-hidden="true" />
              <code>{row.name.split('_').map((word, i) => <Fragment key={i}>{i > 0 && <>_<wbr /></>}{word}</Fragment>)}</code>
              {row.hub && <span className="badge info">{t('execution.controlPlane')}</span>}
            </span>
            <span>
              <span className="dashboard-cell" aria-hidden="true" style={{ width: `${row.calls / maxCalls * 100}%` }} />
              <span className="sr-only">{t('dashboard.calls')} </span>{numbers.format(row.calls)}
            </span>
            <span>
              {row.exceptionCount > 0 && (
                <span className="dashboard-cell" aria-hidden="true" style={{ width: `${row.exceptionCount / maxExceptions * 100}%` }} />
              )}
              <span className="sr-only">{t('dashboard.exceptions')} </span>{numbers.format(row.exceptionCount)}
            </span>
            <span><span className="sr-only">{timing ? p95Label : t('dashboard.nonzeroExit')} </span>
              {timing ? p95(row) : numbers.format(row.nonzeroExit)}</span>
          </summary>
          <dl className="facts">
            {!timing && <><dt>{p95Label}</dt><dd>{p95(row)}</dd></>}
            {details.map(key => <Fragment key={key}>
              <dt>{t(`dashboard.${key}`)}</dt><dd>{numbers.format(row[key])}</dd>
            </Fragment>)}
          </dl>
        </details>)}
      </div>
    </>
  );

  return (
    <>
      <div className="dashboard-row dashboard-tools-heading">
        <div className="dashboard-heading">
          <h3 id="dashboard-tools-title" className="sr-only">{title}</h3>
          {heading}
          <HelpTip label={t('common.helpFor', { title })} content={t(byAuth ? 'dashboard.authHint' : 'dashboard.compareHint')} />
          {loadingRows === 0 && (count > 0 || !failure) && (
            <span className="hint">{t('dashboard.toolCount', { count: numbers.format(count) })}</span>
          )}
          {count > overviewLimit && <span className="hint dashboard-top-tools">· {t('dashboard.topTools', { count: overviewLimit })}</span>}
        </div>
        <div className="dashboard-tool-actions">
          {count > overviewLimit && (
            <Link className="dashboard-view-all" to={{ search: all.toString() }} aria-haspopup="dialog" onClick={() => setPage(1)}
              state={{ ...location.state, listEntryKey: location.key }}>
              {t('dashboard.viewAll')} <ChevronRight className="icon" aria-hidden="true" />
            </Link>
          )}
          {children}
        </div>
      </div>
      <div aria-busy={Boolean(loadingRows)}>{table(rows.slice(0, overviewLimit), 'dashboard-tools-title', showP95)}</div>
      {open && (
        <ModalDialog open wide dialogRef={dialog} ariaLabelledBy="dashboard-detail-title" bodyClassName="dashboard-detail-body"
          onClose={close}
          header={<>
            <h2 id="dashboard-detail-title">{t('dashboard.allTools')} · {numbers.format(count)}</h2>
            <span className="hint">{scope}</span>
          </>}
          footer={pages > 1 ? <DashboardPagination current={current} pages={pages} onChange={setPage} /> : undefined}
        >
          {failure}
          {table(rows.slice((current - 1) * pageSize, current * pageSize), 'dashboard-detail-title', true)}
        </ModalDialog>
      )}
    </>
  );
}
