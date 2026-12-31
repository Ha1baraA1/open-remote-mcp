import { useState } from 'react';

import { CreateCredential, CredentialField, type Issuance } from '@/components/credentials/create-credential';
import { useI18n } from '@/lib/i18n';
import { DeviceDescriptionField, useDeviceDescription } from './device-description-field';

export function CreateDevice({ issuance }: { issuance: Issuance }) {
  const { t } = useI18n();
  const [id, setId] = useState('');
  const description = useDeviceDescription('');
  return (
    <CreateCredential
      issuance={issuance}
      invalid={!id.trim() || description.invalid}
      dirty={id !== '' || description.value !== ''}
      onOpen={() => {
        setId('');
        description.onChange('');
      }}
      body={() => ({ id, description: description.normalized })}
    >
      {saving => <>
        <CredentialField
          name="id"
          value={id}
          onChange={setId}
          label={t('devices.idLabel')}
          pattern="[a-z][a-z0-9\-]{0,31}"
          maxLength={32}
          placeholder="pc"
          readOnly={saving}
          error={t('error.device_id_invalid')}
        />
        <DeviceDescriptionField {...description} readOnly={saving} />
      </>}
    </CreateCredential>
  );
}
