import type { ReactNode } from 'react';
import { Check } from 'lucide-react';

import { Button } from './button';

/** An exclusive result filter, not a tab, switch, or batch action. */
export function FilterOption({ selected, onSelect, children }: {
  selected: boolean;
  onSelect: () => void;
  children: ReactNode;
}) {
  return (
    <Button type="button" className="filter-chip filter-option" aria-pressed={selected} onClick={onSelect}>
      <Check className="filter-mark" aria-hidden="true" />
      {children}
    </Button>
  );
}
