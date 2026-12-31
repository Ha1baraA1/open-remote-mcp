import { LayoutGrid, List } from 'lucide-react';
import { useState } from 'react';

import { Button } from '@/components/ui/button';
import { useI18n } from '@/lib/i18n';

export type ViewMode = 'cards' | 'compact';

export function useViewMode(storageKey: string, defaultMode: ViewMode = 'cards', restoredMode?: ViewMode) {
  const [mode, setMode] = useState<ViewMode>(() => {
    if (restoredMode) return restoredMode;
    try {
      const saved = window.localStorage.getItem(storageKey);
      return saved === 'compact' || saved === 'cards' ? saved : defaultMode;
    } catch {
      return defaultMode;
    }
  });

  function changeMode(value: ViewMode) {
    setMode(value);
    try {
      window.localStorage.setItem(storageKey, value);
    } catch {
      // Ignore storage failures.
    }
  }

  return [mode, changeMode] as const;
}

const views = [
  { mode: 'cards', label: 'common.cardView', Icon: LayoutGrid },
  { mode: 'compact', label: 'common.compactView', Icon: List },
] as const;

export function ViewToggle({ value, onChange }: { value: ViewMode; onChange: (mode: ViewMode) => void }) {
  const { t } = useI18n();
  return (
    <div className="view-toggle" role="group" aria-label={t('common.viewToggleAria')}>
      {views.map(({ mode, label, Icon }) => (
        <Button key={mode} variant="ghost" className="view-toggle-button" aria-label={t(label)} title={t(label)} aria-pressed={value === mode} onClick={() => onChange(mode)}>
          <Icon className="icon" aria-hidden="true" />
        </Button>
      ))}
    </div>
  );
}
