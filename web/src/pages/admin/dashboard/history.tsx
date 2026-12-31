import { HelpTip } from '@/components/overlays/help-tip';
import { Button } from '@/components/ui/button';
import { useI18n } from '@/lib/i18n';
import { formatTime, formatTimeFull } from '@/lib/time';

export type DashboardHistory = {
  finishedFrom: string;
  finishedTo: string;
  buckets: Array<{ from: string; to: string } & (
    | { calls: number; exceptionCalls: number }
    | { calls: null; exceptionCalls: null }
  )>;
};

type Metric = 'calls' | 'exceptionCalls';
export type ChartSelection = { metric: Metric; from: string; to: string };

export function HistoryChart({ history, hourly, selection, onSelect }: {
  history: DashboardHistory;
  hourly: boolean;
  selection: ChartSelection | undefined;
  onSelect: (next: ChartSelection) => void;
}) {
  const { locale, t } = useI18n();
  const count = new Intl.NumberFormat(locale).format;
  const { buckets } = history;
  const metric = selection ? selection.metric : buckets.some(b => b.exceptionCalls) ? 'exceptionCalls' : 'calls';
  const peakIndex = (key: Metric) => buckets.reduce((best, bucket, index) =>
    (bucket[key] ?? -1) > (buckets[best][key] ?? -1) ? index : best, 0);
  const peak = peakIndex(metric);
  // A rolling window can move between visits or polls. A column number has no time identity.
  const selected = selection ? buckets.findIndex(b => b.from === selection.from && b.to === selection.to) : peak;
  const max = buckets[peak][metric] ?? -1;
  const interval = t(hourly ? 'dashboard.hourly' : 'dashboard.daily');
  const label = (value: Metric) => t(value === 'calls' ? 'dashboard.calls' : 'dashboard.exceptionsShort');
  const tick = (value: string) => hourly ? formatTime(value).slice(11, 16) : formatTime(value).slice(5, 10);
  const summary = (bucket: DashboardHistory['buckets'][number]) => bucket.calls === null ? t('dashboard.noSample') :
    `${label('calls')} ${count(bucket.calls)} · ${label('exceptionCalls')} ${count(bucket.exceptionCalls)}`;
  const current = selected < 0 ? undefined : buckets[selected];
  function choose(key: Metric, index: number) {
    const { from, to } = buckets[index];
    onSelect({ metric: key, from, to });
  }

  return (
    <div className="dashboard-history">
      <div className="dashboard-row">
        <div className="dashboard-heading">
          <strong>{interval}</strong>
          <HelpTip label={t('common.helpFor', { title: interval })} content={t('dashboard.historyHint')} />
        </div>
        <div className="view-toggle" role="group" aria-label={interval}>
          {(['calls', 'exceptionCalls'] as const).map(value => (
            <Button key={value} className="view-toggle-button" aria-pressed={value === metric}
              onClick={() => choose(value, peakIndex(value))}>{label(value)}</Button>
          ))}
        </div>
      </div>
      <div className="dashboard-bars" data-metric={metric} role="radiogroup" aria-label={`${interval} · ${label(metric)}`}>
        {buckets.map((bucket, index) => {
          const value = bucket[metric];
          const description = `${formatTimeFull(bucket.from)} – ${formatTimeFull(bucket.to)} · ${summary(bucket)}`;
          return (
            <button key={index} type="button" role="radio" aria-checked={selected === index} tabIndex={(selected < 0 ? peak : selected) === index ? 0 : -1}
              aria-label={description} title={description} data-empty={value === null || undefined}
              onClick={() => choose(metric, index)} onKeyDown={event => {
                let next: number;
                switch (event.key) {
                  case 'ArrowLeft': case 'ArrowUp': next = (index + buckets.length - 1) % buckets.length; break;
                  case 'ArrowRight': case 'ArrowDown': next = (index + 1) % buckets.length; break;
                  case 'Home': next = 0; break;
                  case 'End': next = buckets.length - 1; break;
                  default: return;
                }
                event.preventDefault();
                choose(metric, next);
                event.currentTarget.parentElement!.querySelectorAll('button')[next].focus();
              }}>
              {value !== null && value > 0 && <span style={{ height: `${value / max * 100}%` }} />}
            </button>
          );
        })}
      </div>
      <div className="dashboard-row dashboard-axis" aria-hidden="true">
        <span>{tick(history.finishedFrom)}</span>
        <span>{tick(buckets[Math.floor(buckets.length / 2)].from)}</span>
        <span>{tick(history.finishedTo)}</span>
      </div>
      <div className="dashboard-row dashboard-reading" aria-live="polite">
        {current ? <>
          <span>{formatTime(current.from).slice(5, 16)} – {formatTime(current.to).slice(hourly ? 11 : 5, 16)}</span>
          <strong>{summary(current)}</strong>
        </> : selection && (
          <span className="dashboard-shifted">
            {t('dashboard.shifted', { from: formatTime(selection.from), to: formatTime(selection.to) })}
          </span>
        )}
      </div>
    </div>
  );
}
