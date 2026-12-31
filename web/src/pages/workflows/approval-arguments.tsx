import { memo } from 'react';

import { Notice } from '@/components/ui/notice';
import { useI18n } from '@/lib/i18n';
import { diffLines } from './approval-diff';

type TextEdit = { old_text: string; new_text: string };
type RangeEdit = {
  start_line: number;
  end_line: number;
  expected_start_prefix: string;
  expected_end_prefix: string;
  new_text: string;
};
type Edit = TextEdit | RangeEdit;

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasOnly(value: Record<string, unknown>, keys: string[]) {
  return Object.keys(value).every(key => keys.includes(key));
}

function isSingleLineAnchor(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && !/[\r\n]/.test(value);
}

function isTextEdit(value: unknown): value is TextEdit {
  return isObject(value) && typeof value.old_text === 'string' && typeof value.new_text === 'string'
    && hasOnly(value, ['old_text', 'new_text']);
}

function isRangeEdit(value: unknown): value is RangeEdit {
  return isObject(value)
    && typeof value.start_line === 'number' && Number.isInteger(value.start_line) && value.start_line >= 1
    && typeof value.end_line === 'number' && Number.isInteger(value.end_line) && value.end_line >= value.start_line
    && isSingleLineAnchor(value.expected_start_prefix)
    && isSingleLineAnchor(value.expected_end_prefix)
    && typeof value.new_text === 'string'
    && hasOnly(value, ['start_line', 'end_line', 'expected_start_prefix', 'expected_end_prefix', 'new_text']);
}

function isEdit(value: unknown): value is Edit {
  return isTextEdit(value) || isRangeEdit(value);
}

function isEnvironment(value: unknown): value is Record<string, string> {
  return isObject(value) && Object.values(value).every(entry => typeof entry === 'string');
}

type RawInteger = { rawJSON: string };
type Scalar = string | number | boolean | RawInteger;
const numericJSON: JSON & {
  rawJSON?: (source: string) => RawInteger;
  isRawJSON?: (value: unknown) => boolean;
} = JSON;

type ArgumentPreview = {
  value: unknown;
  json: string;
  copy: string;
};

export function approvalPreview(toolName: string, raw: string): ArgumentPreview | null {
  const capability = toolName.startsWith('cap.');
  let exact = true;
  let value: unknown;
  try {
    value = JSON.parse(raw, capability ? (_key: string, item: unknown, context?: { source: string }) => {
      if (typeof item !== 'number' || Number.isSafeInteger(item)) return item;
      if (context && numericJSON.rawJSON) return numericJSON.rawJSON(context.source);
      exact = false;
      return item;
    } : undefined);
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
    return capability ? null : { value: null, json: raw, copy: raw };
  }
  if (capability) {
    if (!isObject(value)) return null;
    // Older browsers cannot round-trip int64. Only the server-projected text is safe to show verbatim.
    if (!exact) return Object.hasOwn(value, 'contract_hash') ? null : { value: null, json: raw, copy: raw };
    delete value.contract_hash;
  }
  const json = JSON.stringify(value, null, 2);
  return { value, json, copy: capability ? json : raw };
}

function isParameters(value: unknown): value is Record<string, Scalar> {
  return isObject(value) && Object.values(value).every(item =>
    typeof item === 'string' || typeof item === 'number' || typeof item === 'boolean' || numericJSON.isRawJSON?.(item));
}

function visibleText(text: string) {
  const parts = text.split(/([\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069])/);
  if (parts.length === 1) return text;
  return parts.map((part, index) => {
    if (index % 2 === 0) return part;
    const label = part === '\r' ? 'CR'
      : part === '\x1b' ? 'ESC'
      : 'U+' + part.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0');
    return <mark className="approval-escape" key={index}>{`<${label}>`}</mark>;
  });
}

export function approvalTarget(tool: string, value: unknown, id: string) {
  if (!isObject(value) || tool.startsWith('cap.')) return id;
  const command = tool === 'run_command';
  const target = command ? value.command : value.path;
  if (typeof target !== 'string' || !target.trim()) return id;
  const short = target.length <= 64 ? target : command
    ? target.slice(0, 24) + '…' + target.slice(-39)
    : '…' + target.slice(-63);
  return visibleText(short.replaceAll('\n', ' ↵ '));
}

function formattedJSON(json: string) {
  // Stringify escapes C0 controls. Restore just those badges, preserving literal backslashes and JSON \n and \t.
  const text = json.replace(/\\\\|\\(?:[bfr]|u00[01][\da-f])/g, escape => {
    switch (escape) {
      case '\\\\': return escape;
      case '\\b': return '\b';
      case '\\f': return '\f';
      case '\\r': return '\r';
      default: return String.fromCharCode(Number.parseInt(escape.slice(2), 16));
    }
  });
  return visibleText(text);
}

function Fact({ label, value }: { label: string; value: Scalar }) {
  return <div><dt>{label}</dt><dd>{visibleText(typeof value === 'object' ? value.rawJSON : String(value))}</dd></div>;
}

function CodeBlock({ label, text }: { label: string; text: string }) {
  return (
    <div className="approval-code">
      <span>{label}</span>
      <pre className="approval-parameters" aria-label={label} tabIndex={0}>{visibleText(text)}</pre>
    </div>
  );
}

function EditDiff({ edit }: { edit: Edit }) {
  const { t } = useI18n();
  if (!isTextEdit(edit)) {
    return <>
      <dl className="approval-meta">
        <Fact label="lines" value={`${edit.start_line}–${edit.end_line}`} />
        <Fact label="expected_start_prefix" value={edit.expected_start_prefix} />
        <Fact label="expected_end_prefix" value={edit.expected_end_prefix} />
      </dl>
      <Notice warning>{t('approvals.unseenLineRange')}</Notice>
      {edit.new_text !== '' && <CodeBlock label="new_text" text={edit.new_text} />}
    </>;
  }
  const lines = diffLines(edit.old_text, edit.new_text);
  if (lines === null) {
    return <>
      <Notice info>{t('approvals.largeDiff')}</Notice>
      <CodeBlock label="old_text" text={edit.old_text} />
      <CodeBlock label="new_text" text={edit.new_text} />
    </>;
  }
  return (
    <pre className="approval-parameters approval-diff" tabIndex={0}>
      {lines.map((line, index) => line.kind === 'omitted' ? (
        <span className="approval-diff-omitted" key={index}>{t('approvals.omittedLines', { count: line.count })}</span>
      ) : (
        <span className="approval-diff-line" data-change={line.kind} key={index}>
          <span>{line.kind === 'remove' ? '-' : line.kind === 'add' ? '+' : ' '}</span>
          <span>{visibleText(line.text)}</span>
        </span>
      ))}
    </pre>
  );
}

function toolView(toolName: string, args: unknown, t: ReturnType<typeof useI18n>['t']) {
  if (!isObject(args)) return null;
  if (toolName.startsWith('cap.')) {
    const { arguments: params, defaults, timeout_seconds } = args;
    if (!hasOnly(args, ['arguments', 'defaults', 'timeout_seconds']) || !isParameters(params)
      || (defaults !== undefined && !isParameters(defaults))
      || (timeout_seconds !== undefined && typeof timeout_seconds !== 'number')) return null;
    const entries = Object.entries(params);
    const facts = entries.filter(([, value]) => typeof value !== 'string' || !value.includes('\n'));
    const blocks = entries.filter((entry): entry is [string, string] => typeof entry[1] === 'string' && entry[1].includes('\n'));
    const hasMeta = timeout_seconds !== undefined || facts.length > 0;
    const appliedDefaults = defaults === undefined ? [] : Object.entries(defaults);
    return <>
      {hasMeta && (
        <dl className="approval-meta">
          {timeout_seconds !== undefined && <Fact label="timeout_seconds" value={timeout_seconds} />}
          {facts.map(([key, value]) => <Fact key={key} label={key} value={value} />)}
        </dl>
      )}
      {blocks.map(([key, text]) => <CodeBlock key={key} label={key} text={text} />)}
      {appliedDefaults.length > 0 && (
        <div className="approval-code">
          <span>{t('approvals.capabilityDefaults')}</span>
          <dl className="approval-meta">
            {appliedDefaults.map(([key, value]) => <Fact key={key} label={key} value={value} />)}
          </dl>
        </div>
      )}
      {!hasMeta && blocks.length === 0 && !appliedDefaults.length && <p className="hint">{t('approvals.capabilityNoArguments')}</p>}
    </>;
  }
  switch (toolName) {
    case 'edit_file': {
      const { path, condition, ...change } = args;
      const batch = 'edits' in change;
      const edits = batch ? change.edits : [change];
      if (typeof path !== 'string' || (condition !== undefined && condition !== 'if_revision') || (batch && !hasOnly(change, ['edits']))
        || !Array.isArray(edits) || !edits.length || !edits.every(isEdit)) return null;
      return <>
        <dl className="approval-meta">
          <Fact label="path" value={path} />
          {condition !== undefined && <Fact label="condition" value={condition} />}
          {batch && <Fact label="edits" value={edits.length} />}
        </dl>
        {edits.map((edit, index) => (
          <div className="approval-code" key={index}>
            {batch && <span>{t('approvals.editNumber', { index: index + 1 })}</span>}
            <EditDiff edit={edit} />
          </div>
        ))}
      </>;
    }
    case 'write_file': {
      const { path, mode, content, condition } = args;
      if (!hasOnly(args, ['path', 'mode', 'content', 'condition']) || typeof path !== 'string' || typeof content !== 'string'
        || (condition !== undefined && condition !== 'if_absent' && condition !== 'if_revision')
        || (mode !== undefined && typeof mode !== 'string')) return null;
      return <>
        <dl className="approval-meta">
          <Fact label="path" value={path} />
          {condition !== undefined && <Fact label="condition" value={condition} />}
          {mode !== undefined && <Fact label="mode" value={mode} />}
        </dl>
        {content === '' ? <Notice warning>{t('approvals.emptyContent')}</Notice> : <CodeBlock label="content" text={content} />}
      </>;
    }
    case 'run_command': {
      const { command, cwd, timeout_seconds, env, stdin } = args;
      if (!hasOnly(args, ['command', 'cwd', 'timeout_seconds', 'env', 'stdin']) || typeof command !== 'string'
        || (cwd !== undefined && typeof cwd !== 'string') || (stdin !== undefined && typeof stdin !== 'string')
        || (timeout_seconds !== undefined && typeof timeout_seconds !== 'number')
        || (env !== undefined && !isEnvironment(env))) return null;
      return <>
        <dl className="approval-meta">
          {cwd !== undefined && <Fact label="cwd" value={cwd} />}
          {timeout_seconds !== undefined && <Fact label="timeout_seconds" value={timeout_seconds} />}
          {env && Object.entries(env).map(([key, value]) => <Fact key={key} label="env" value={key + '=' + value} />)}
        </dl>
        <CodeBlock label="command" text={command} />
        {stdin && <CodeBlock label="stdin" text={stdin} />}
      </>;
    }
    case 'session_send': {
      const { name, text, key, enter = false } = args;
      if (!hasOnly(args, ['name', 'text', 'key', 'enter']) || typeof name !== 'string' || typeof enter !== 'boolean'
        || (text !== undefined && typeof text !== 'string') || (key !== undefined && typeof key !== 'string')
        || (text === undefined) === (key === undefined)) return null;
      return <>
        <dl className="approval-meta">
          <Fact label="name" value={name} />
          {key !== undefined && <Fact label="key" value={key} />}
          <Fact label="enter" value={enter} />
        </dl>
        {!enter && text !== undefined && /[\n\r]/.test(text) && <Notice warning>{t('approvals.implicitEnter')}</Notice>}
        {text !== undefined && <CodeBlock label="text" text={text} />}
      </>;
    }
    default: return null;
  }
}

export const ApprovalArguments = memo(function ApprovalArguments({ toolName, preview, truncated }: {
  toolName: string;
  preview: ArgumentPreview;
  truncated: boolean;
}) {
  const { t } = useI18n();
  const view = truncated ? null : toolView(toolName, preview.value, t);
  const json = preview.value === null ? visibleText(preview.json) : formattedJSON(preview.json);
  if (!view) {
    return <pre className="approval-parameters" role="region" aria-label={t('approvals.argumentsAria')} tabIndex={0}>{json}</pre>;
  }
  return (
    <div className="approval-arguments" role="region" aria-label={t('approvals.argumentsAria')}>
      {view}
      <details className="disclosure">
        <summary>{t('approvals.rawJSON')}</summary>
        <pre className="approval-parameters" tabIndex={0}>{json}</pre>
      </details>
    </div>
  );
});
