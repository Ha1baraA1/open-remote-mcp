import { useId, useState, type Ref } from 'react';

import { OptionalMark } from '@/components/ui/optional-mark';
import {
  deviceDescription,
  maxDeviceDescriptionBytes,
  recommendedDeviceDescriptionBytes,
} from '@/lib/device-description';
import { useI18n } from '@/lib/i18n';

export function useDeviceDescription(initial: string) {
  const [value, onChange] = useState(initial);
  const { normalized, bytes, hasControlChars } = deviceDescription(value);
  const overLimit = bytes > maxDeviceDescriptionBytes;
  const overRecommended = !overLimit && bytes > recommendedDeviceDescriptionBytes;
  return {
    value,
    normalized,
    onChange,
    bytes,
    overLimit,
    overRecommended,
    hasControlChars,
    invalid: overLimit || hasControlChars,
  };
}

export function DeviceDescriptionField({
  value,
  onChange,
  bytes,
  overRecommended,
  hasControlChars,
  invalid,
  readOnly,
  ref,
  shortcutsId,
}: ReturnType<typeof useDeviceDescription> & {
  readOnly: boolean;
  ref?: Ref<HTMLInputElement>;
  shortcutsId?: string;
}) {
  const { t } = useI18n();
  const id = useId();
  const hintId = id + '-hint';
  return (
    <div className="field">
      <label htmlFor={id}>{t('devices.descriptionLabel')}<OptionalMark /></label>
      <input
        type="text"
        id={id}
        ref={ref}
        name="description"
        value={value}
        onChange={event => onChange(event.target.value)}
        placeholder={t('devices.descriptionPlaceholder')}
        readOnly={readOnly}
        aria-invalid={invalid || undefined}
        aria-describedby={shortcutsId ? hintId + ' ' + shortcutsId : hintId}
      />
      <div className="field-footnote" id={hintId}>
        {invalid ? (
          <span className="context-over-limit" role="alert">
            {hasControlChars
              ? t('error.device_description_invalid')
              : t('context.overLimit', { limit: maxDeviceDescriptionBytes })}
          </span>
        ) : overRecommended ? (
          <span className="context-over-budget">{t('context.overRecommended', { recommended: recommendedDeviceDescriptionBytes })}</span>
        ) : (
          <span>{t('devices.descriptionHint')}</span>
        )}
        <span className={invalid ? 'field-count over-limit' : overRecommended ? 'field-count over-budget' : 'field-count'}>
          {t('context.bytesWithBudget', { bytes, recommended: recommendedDeviceDescriptionBytes, limit: maxDeviceDescriptionBytes })}
        </span>
      </div>
    </div>
  );
}
