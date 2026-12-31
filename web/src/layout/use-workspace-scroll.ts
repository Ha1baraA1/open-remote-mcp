import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { useLocation, useNavigationType } from 'react-router';

import { sectionPath } from './navigation';

function getPageScrollEl(mainEl: HTMLElement | null): HTMLElement | null {
  return mainEl?.querySelector<HTMLElement>('[data-page-scroll]') ?? null;
}

type SavedScroll = {
  pageTop: number;
  mainTop: number;
  winTop: number;
};

function readCurrentScroll(mainEl: HTMLElement | null): SavedScroll {
  const pageScroll = getPageScrollEl(mainEl);
  return {
    pageTop: pageScroll?.scrollTop ?? 0,
    mainTop: mainEl?.scrollTop ?? 0,
    winTop: window.scrollY,
  };
}

function applySavedScroll(mainEl: HTMLElement | null, target: SavedScroll) {
  const pageScroll = getPageScrollEl(mainEl);
  pageScroll?.scrollTo(0, target.pageTop);
  mainEl?.scrollTo(0, target.mainTop);
  window.scrollTo(0, target.winTop);
}

export function useWorkspaceScroll() {
  const location = useLocation();
  const { pathname } = location;
  const navigationType = useNavigationType();
  const main = useRef<HTMLElement>(null);
  const [hasBackToTop, setHasBackToTop] = useState(false);
  const scrollPositions = useRef(new Map<string, SavedScroll>());
  const currentHistoryEntry = useRef(location.key);
  const previousPathname = useRef(pathname);

  const setBoundedScrollEntry = useCallback((key: string, value: SavedScroll) => {
    const store = scrollPositions.current;
    store.delete(key);
    store.set(key, value);
    while (store.size > 50) {
      const oldest = store.keys().next().value;
      if (oldest === undefined) break;
      store.delete(oldest);
    }
  }, []);

  useEffect(() => {
    const container = main.current;
    if (!container) return;

    function syncScrollState() {
      const current = readCurrentScroll(container);
      setBoundedScrollEntry(currentHistoryEntry.current, current);
      const maxTop = Math.max(current.pageTop, current.mainTop, current.winTop);
      setHasBackToTop(maxTop > 200);
    }

    // Use capture on main so any mounted or replaced [data-page-scroll] body triggers immediately.
    container.addEventListener('scroll', syncScrollState, { capture: true, passive: true });
    window.addEventListener('scroll', syncScrollState, { passive: true });
    syncScrollState();
    return () => {
      container.removeEventListener('scroll', syncScrollState, true);
      window.removeEventListener('scroll', syncScrollState);
    };
  }, [pathname, setBoundedScrollEntry]);

  // Reset PageFrame body scroll to top when the user edits filters/search or clicks tabs in fixed controls.
  useEffect(() => {
    const container = main.current;
    if (!container) return;
    function resetOnControlChange(event: Event) {
      if ((event as InputEvent).isComposing) return;
      const target = event.target;
      if (!(target instanceof Element)) return;
      if (!target.closest('[data-page-controls]')) return;
      if (target.closest('[data-preserve-control-scroll]')) return;
      if (event.type === 'click' && target.closest('[data-preserve-tab-scroll] [role="tab"]')) return;
      const kind = event.type;
      const shouldReset = kind === 'compositionend'
        || (kind === 'input' && target.matches('input, select'))
        || (kind === 'click' && Boolean(target.closest('[role="tab"], .filter-chip, .view-toggle-button, .search-field-clear')));
      if (!shouldReset) return;
      const pageScroll = getPageScrollEl(container);
      if (pageScroll && !pageScroll.contains(target) && pageScroll.scrollTop > 0) {
        pageScroll.scrollTo(0, 0);
      }
    }
    container.addEventListener('input', resetOnControlChange, true);
    container.addEventListener('compositionend', resetOnControlChange, true);
    container.addEventListener('click', resetOnControlChange, true);
    return () => {
      container.removeEventListener('input', resetOnControlChange, true);
      container.removeEventListener('compositionend', resetOnControlChange, true);
      container.removeEventListener('click', resetOnControlChange, true);
    };
  }, []);

  useLayoutEffect(() => {
    const samePath = sectionPath(previousPathname.current) === sectionPath(pathname);
    const prevKey = currentHistoryEntry.current;
    previousPathname.current = pathname;
    currentHistoryEntry.current = location.key;
    const store = scrollPositions.current;
    const zero: SavedScroll = { pageTop: 0, mainTop: 0, winTop: 0 };

    if (navigationType === 'POP') {
      const saved = store.get(location.key) ?? zero;
      if (saved.pageTop === 0 && saved.mainTop === 0 && saved.winTop === 0) {
        applySavedScroll(main.current, saved);
        return;
      }
      const container = main.current!;
      // Lazy routes and permission checks can leave the scroll body empty until a response arrives.
      const observer = new MutationObserver(restore);
      const input = new AbortController();
      function stop() {
        observer.disconnect();
        input.abort();
      }
      function restore() {
        applySavedScroll(container, saved);
        const actual = readCurrentScroll(container);
        if (actual.pageTop >= saved.pageTop && actual.mainTop >= saved.mainTop && actual.winTop >= saved.winTop) stop();
      }
      for (const event of ['pointerdown', 'wheel', 'keydown', 'touchstart']) {
        window.addEventListener(event, stop, { capture: true, passive: true, signal: input.signal });
      }
      observer.observe(container, { childList: true, subtree: true });
      restore();
      return stop;
    }

    if (samePath && (navigationType === 'REPLACE' || location.state?.listEntryKey === prevKey)) {
      const prevSaved = store.get(prevKey);
      if (navigationType === 'REPLACE' && prevKey !== location.key) store.delete(prevKey);
      const live = readCurrentScroll(main.current);
      setBoundedScrollEntry(location.key, {
        pageTop: live.pageTop || prevSaved?.pageTop || 0,
        mainTop: live.mainTop || prevSaved?.mainTop || 0,
        winTop: live.winTop || prevSaved?.winTop || 0,
      });
      return;
    }

    applySavedScroll(main.current, zero);
    setBoundedScrollEntry(location.key, zero);
    setHasBackToTop(false);
  }, [location.key, location.state, navigationType, pathname, setBoundedScrollEntry]);

  function scrollToTop() {
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const behavior: ScrollBehavior = reduced ? 'auto' : 'smooth';
    getPageScrollEl(main.current)?.scrollTo({ top: 0, behavior });
    main.current?.scrollTo({ top: 0, behavior });
    window.scrollTo({ top: 0, behavior });
  }

  return { main, hasBackToTop, scrollToTop };
}
