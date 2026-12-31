import { AppWindow, Laptop, Monitor, Smartphone, Terminal } from 'lucide-react';

export function PlatformIcon({ platform }: { platform: string }) {
  const lower = platform.toLowerCase();
  const Icon = lower.includes('android') || lower.includes('termux') ? Smartphone
    : lower.includes('darwin') || lower.includes('mac') ? Laptop
    : lower.includes('linux') ? Terminal
    : lower.includes('windows') ? AppWindow
    : Monitor;
  return <Icon className="icon" aria-hidden="true" />;
}
