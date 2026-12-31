import { Search, X } from 'lucide-react';
import { useEffect, useId, useRef, useState } from 'react';

import { Button } from './button';

type SearchInputProps = {
  value: string;
  onChange: (value: string) => void;
  placeholder: string;
  label: string;
  clearLabel: string;
  controlsId?: string;
};

export function SearchInput({
  value,
  onChange,
  placeholder,
  label,
  clearLabel,
  controlsId,
}: SearchInputProps) {
  const inputId = useId();
  const inputRef = useRef<HTMLInputElement>(null);
  const composingRef = useRef(false);
  const [draft, setDraft] = useState(value);

  useEffect(() => {
    if (!composingRef.current) setDraft(value);
  }, [value]);

  return (
    <div className="search-field">
      <label className="sr-only" htmlFor={inputId}>{label}</label>
      <Search className="icon" aria-hidden="true" />
      <input
        ref={inputRef}
        id={inputId}
        type="search"
        name="q"
        maxLength={128}
        value={draft}
        placeholder={placeholder}
        aria-controls={controlsId}
        onCompositionStart={() => {
          composingRef.current = true;
        }}
        onCompositionEnd={event => {
          composingRef.current = false;
          const next = event.currentTarget.value;
          setDraft(next);
          onChange(next);
        }}
        onChange={event => {
          const next = event.currentTarget.value;
          setDraft(next);
          if (!composingRef.current) onChange(next);
        }}
        onKeyDown={event => {
          const composing = composingRef.current || event.nativeEvent.isComposing || event.keyCode === 229;
          if (event.key === 'Enter' && !composing) {
            event.preventDefault();
            return;
          }
          if (event.key === 'Escape') {
            if (composing) return;
            if (draft !== '' || value !== '') {
              event.preventDefault();
              event.stopPropagation();
              setDraft('');
              onChange('');
            }
          }
        }}
      />
      {draft && (
        <Button
          variant="ghost"
          className="search-field-clear"
          aria-label={clearLabel}
          onClick={() => {
            composingRef.current = false;
            setDraft('');
            onChange('');
            inputRef.current?.focus();
          }}
        >
          <X className="icon" aria-hidden="true" />
        </Button>
      )}
    </div>
  );
}
