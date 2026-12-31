import { useLayoutEffect, useRef, type ReactNode } from 'react';

export type TabItem<K extends string = string> = {
  id: K;
  label: ReactNode;
  count?: number;
  countAriaLabel?: string;
};

export function nextTabIndex(key: string, current: number, count: number): number | undefined {
  switch (key) {
    case 'ArrowRight': return (current + 1) % count;
    case 'ArrowLeft': return (current + count - 1) % count;
    case 'Home': return 0;
    case 'End': return count - 1;
  }
}

function revealTab(list: HTMLElement, tab: HTMLElement) {
  const listLeft = list.getBoundingClientRect().left + list.clientLeft;
  const listRight = listLeft + list.clientWidth;
  const bounds = tab.getBoundingClientRect();
  if (bounds.left < listLeft) list.scrollLeft -= Math.ceil(listLeft - bounds.left);
  else if (bounds.right > listRight) list.scrollLeft += Math.ceil(bounds.right - listRight);
}

export function TabBar<K extends string = string>({
  ariaLabel,
  tabs,
  activeTab,
  panelId,
  idPrefix,
  onSelect,
  actions,
  preserveScroll = false,
}: {
  ariaLabel: string;
  tabs: readonly TabItem<K>[];
  activeTab: K;
  panelId: string;
  idPrefix: string;
  onSelect: (tab: K) => void;
  actions?: ReactNode;
  preserveScroll?: boolean;
}) {
  const listRef = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    const list = listRef.current;
    const selected = list?.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]');
    if (!list || !selected) return;

    const updateEdges = () => {
      list.toggleAttribute('data-scroll-left', list.scrollLeft > 1);
      list.toggleAttribute('data-scroll-right', list.scrollWidth - list.clientWidth - list.scrollLeft > 1);
    };
    const revealSelected = () => {
      revealTab(list, selected);
      updateEdges();
    };
    // Counts, fonts and the viewport can change tab widths after selection.
    const observer = new ResizeObserver(revealSelected);
    observer.observe(list);
    list.querySelectorAll('[role="tab"]').forEach(tab => observer.observe(tab));
    list.addEventListener('scroll', updateEdges, { passive: true });
    revealSelected();
    return () => {
      list.removeEventListener('scroll', updateEdges);
      observer.disconnect();
    };
  }, [activeTab, tabs]);

  return (
    <div className="tab-bar">
      <div
        className="tab-list"
        ref={listRef}
        role="tablist"
        data-preserve-tab-scroll={preserveScroll || undefined}
        aria-label={ariaLabel}
        onKeyDown={event => {
          if (event.nativeEvent.isComposing || event.keyCode === 229) return;
          const tabButtons = Array.from(event.currentTarget.querySelectorAll<HTMLElement>('[role="tab"]'));
          const focusedIdx = tabButtons.indexOf(document.activeElement as HTMLElement);
          const index = focusedIdx >= 0 ? focusedIdx : tabs.findIndex(item => item.id === activeTab);
          if (index < 0) return;
          const nextIndex = nextTabIndex(event.key, index, tabs.length);
          if (nextIndex === undefined) return;
          event.preventDefault();
          onSelect(tabs[nextIndex].id);
          const target = tabButtons[nextIndex];
          revealTab(event.currentTarget, target);
          target.focus({ preventScroll: true });
        }}
      >
        {tabs.map(item => {
          const selected = item.id === activeTab;
          const labelStr = typeof item.label === 'string' ? item.label : undefined;
          return (
            <button
              key={item.id}
              id={`${idPrefix}-${item.id}`}
              type="button"
              role="tab"
              className="tab-trigger"
              data-text={labelStr}
              aria-selected={selected}
              aria-controls={panelId}
              tabIndex={selected ? 0 : -1}
              onClick={() => {
                if (item.id !== activeTab) onSelect(item.id);
              }}
            >
              <span className="tab-trigger-label" data-text={labelStr}>{item.label}</span>
              {item.count !== undefined && (
                <span className="tab-trigger-count" aria-label={item.countAriaLabel}>
                  {item.count}
                </span>
              )}
            </button>
          );
        })}
      </div>
      {actions && <div className="tab-actions">{actions}</div>}
    </div>
  );
}
