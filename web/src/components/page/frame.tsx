import { useEffect, useRef, useSyncExternalStore, type ReactNode } from 'react';

type PageScrollMode = 'body' | 'controls' | 'page';

const pageScrollMedia = typeof window === 'undefined' ? [] : [
  window.matchMedia('(height < 28rem)'),
  window.matchMedia('(height < 37.5rem)'),
  window.matchMedia('(width < 48rem)'),
];

function subscribePageScrollMode(callback: () => void) {
  pageScrollMedia.forEach(query => query.addEventListener('change', callback));
  return () => pageScrollMedia.forEach(query => query.removeEventListener('change', callback));
}

type BasePageFrameProps = {
  busy?: boolean;
  heading?: ReactNode;
  tabs?: ReactNode;
  filters?: ReactNode;
  flowControlsOnPhone?: boolean;
  dock?: ReactNode;
  className?: string;
  children: ReactNode;
};

type PageFrameProps =
  | (BasePageFrameProps & {
      layout: 'list' | 'settings' | 'overview';
      index?: never;
    })
  | (BasePageFrameProps & {
      layout: 'workspace';
      index?: ReactNode;
    });

export function PageFrame({
  layout,
  busy,
  heading,
  index,
  tabs,
  filters,
  flowControlsOnPhone = false,
  dock,
  className,
  children,
}: PageFrameProps) {
  const frameRef = useRef<HTMLDivElement>(null);
  const flowRef = useRef<HTMLDivElement>(null);
  const bodyScrollRef = useRef<HTMLDivElement>(null);
  const scrollMode = useSyncExternalStore<PageScrollMode>(
    subscribePageScrollMode,
    () => pageScrollMedia[0]?.matches ? 'page'
      : pageScrollMedia[1]?.matches || (flowControlsOnPhone && pageScrollMedia[2]?.matches) ? 'controls' : 'body',
    () => 'body',
  );
  const dockRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const dockEl = dockRef.current;
    const scrollEl = (scrollMode === 'page' ? frameRef : scrollMode === 'controls' ? flowRef : bodyScrollRef).current;
    if (!scrollEl) return;
    if (!dockEl) {
      scrollEl.style.removeProperty('--dock');
      document.documentElement.style.removeProperty('--page-dock-height');
      return;
    }
    const update = () => {
      const h = `${dockEl.offsetHeight}px`;
      scrollEl.style.setProperty('--dock', h);
      document.documentElement.style.setProperty('--page-dock-height', h);
    };
    const observer = new ResizeObserver(update);
    observer.observe(dockEl);
    update();
    return () => {
      observer.disconnect();
      scrollEl.style.removeProperty('--dock');
      document.documentElement.style.removeProperty('--page-dock-height');
    };
  }, [Boolean(dock), scrollMode]);

  const controls = (tabs || filters) && (
    <div className="page-frame-controls" data-page-controls="">
      {tabs}
      {filters}
    </div>
  );
  const hasIndex = layout === 'workspace' && Boolean(index);

  return (
    <div
      ref={frameRef}
      className={['page-frame', className].filter(Boolean).join(' ')}
      data-layout={layout}
      data-scroll-mode={scrollMode}
      data-scroll-controls={scrollMode !== 'body' || undefined}
      data-page-scroll={scrollMode === 'page' ? '' : undefined}
      tabIndex={scrollMode === 'page' ? -1 : undefined}
      data-page-frame=""
    >
      {heading && <div className="page-frame-heading">{heading}</div>}
      <div className="page-frame-stage" data-has-index={hasIndex || undefined}>
        {hasIndex && (
          <div className="page-frame-index" data-page-index="">
            {index}
          </div>
        )}
        <div
          ref={flowRef}
          className="page-frame-flow"
          data-page-scroll={scrollMode === 'controls' ? '' : undefined}
          tabIndex={scrollMode === 'controls' ? -1 : undefined}
        >
          {controls}
          <div
            ref={bodyScrollRef}
            className="page-frame-scroll"
            data-page-scroll={scrollMode === 'body' ? '' : undefined}
            tabIndex={scrollMode === 'body' ? -1 : undefined}
          >
            <div className="page-frame-body" aria-busy={busy}>
              {children}
            </div>
          </div>
        </div>
        {dock && (
          <div ref={dockRef} className="page-frame-dock">
            {dock}
          </div>
        )}
      </div>
    </div>
  );
}
