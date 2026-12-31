type NavigationGuard = () => void | (() => void);

let activeGuard: { prepare: NavigationGuard } | undefined;

export function registerReauthNavigationGuard(guard: NavigationGuard): () => void {
  const registration = { prepare: guard };
  activeGuard = registration;
  return () => {
    if (activeGuard === registration) activeGuard = undefined;
  };
}

export function prepareReauthNavigation(): void | (() => void) {
  return activeGuard?.prepare();
}
