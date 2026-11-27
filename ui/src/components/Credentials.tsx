import { useEffect, useId, useRef, useState } from 'react';
import { api } from '../api/client';
import { type AuthType, type ConnectionSettings as Settings, emptySecret, type HeaderSetting } from '../settings';

interface Props {
  settings: Settings;
  onChange: (settings: Settings) => void;
  /** Whether secrets can come from the inspector's environment variables; a shared inspector says no. */
  envSecrets: boolean;
  /** Says where the headers go. */
  headersHelp: string;
}

const authLabels: Record<AuthType, string> = { none: 'None', bearer: 'Bearer token', basic: 'Basic', apiKey: 'API key' };

const oauthFieldsKey = 'a2a-inspector.oauth';

interface OAuthFields {
  authUrl: string;
  tokenUrl: string;
  clientId: string;
  scope: string;
  clientAuth: 'basic' | 'body';
}

function loadOAuthFields(): OAuthFields {
  const fallback: OAuthFields = { authUrl: '', tokenUrl: '', clientId: '', scope: 'openid', clientAuth: 'basic' };
  try {
    return { ...fallback, ...JSON.parse(localStorage.getItem(oauthFieldsKey) ?? '{}') };
  } catch {
    return fallback;
  }
}

/**
 * Gets a bearer token with the OAuth 2.0 authorization code flow. The backend keeps the client
 * secret and exchanges the code; the token it returns goes into the bearer secret.
 */
function OAuthLogin({ onToken }: { onToken: (token: string) => void }) {
  const id = useId();
  const [fields, setFields] = useState(loadOAuthFields);
  const [clientSecret, setClientSecret] = useState('');
  const [useIdToken, setUseIdToken] = useState(false);
  const [status, setStatus] = useState('');
  const [busy, setBusy] = useState(false);
  const cancel = useRef<() => void>(() => {});
  useEffect(() => () => cancel.current(), []);
  const callbackUrl = `${window.location.origin}/oauth/callback`;
  const set = (change: Partial<OAuthFields>) => setFields((f) => ({ ...f, ...change }));

  const login = async () => {
    cancel.current();
    let cancelled = false;
    cancel.current = () => {
      cancelled = true;
    };
    setBusy(true);
    setStatus('');
    // The popup opens before the request, so browsers don't block it.
    const popup = window.open('', 'a2a-inspector-oauth', 'width=520,height=720');
    try {
      localStorage.setItem(oauthFieldsKey, JSON.stringify(fields));
      const { state, authUrl } = await api.oauthStart({ ...fields, clientSecret, redirectUri: callbackUrl });
      if (popup) popup.location.href = authUrl;
      else window.open(authUrl, '_blank');
      setStatus('Waiting for you to sign in in the other window…');
      for (let i = 0; i < 200 && !cancelled; i++) {
        await new Promise((r) => setTimeout(r, 1500));
        if (cancelled) return;
        const result = await api.oauthStatus(state);
        if (result.status === 'pending') continue;
        if (result.status === 'error') throw new Error(result.error);
        const token = useIdToken ? result.token.idToken : result.token.accessToken;
        if (!token) throw new Error(useIdToken ? 'The identity provider returned no ID token.' : 'The identity provider returned no access token.');
        onToken(token);
        setStatus(`Token received${result.token.expiresIn ? `, valid for ${Math.round(result.token.expiresIn / 60)} minutes` : ''}.`);
        popup?.close();
        return;
      }
      if (!cancelled) throw new Error('Timed out waiting for the login.');
    } catch (err) {
      popup?.close();
      setStatus(err instanceof Error ? err.message : String(err));
    } finally {
      if (!cancelled) setBusy(false);
    }
  };

  return (
    <details className="oauth-login">
      <summary>Get a token with OAuth 2.0 (Authorization Code)</summary>
      <p className="help">
        Register <code>{callbackUrl}</code> as a redirect URI of the client. The client secret is only used for this login and isn't saved.
      </p>
      <div className="fields">
        <label htmlFor={`${id}-auth`}>Auth URL</label>
        <input id={`${id}-auth`} type="url" autoComplete="off" spellCheck={false} value={fields.authUrl} onChange={(e) => set({ authUrl: e.target.value })} />
        <label htmlFor={`${id}-token`}>Access Token URL</label>
        <input id={`${id}-token`} type="url" autoComplete="off" spellCheck={false} value={fields.tokenUrl} onChange={(e) => set({ tokenUrl: e.target.value })} />
        <label htmlFor={`${id}-client`}>Client ID</label>
        <input id={`${id}-client`} type="text" autoComplete="off" spellCheck={false} value={fields.clientId} onChange={(e) => set({ clientId: e.target.value })} />
        <label htmlFor={`${id}-secret`}>Client Secret</label>
        <input id={`${id}-secret`} type="password" autoComplete="off" spellCheck={false} value={clientSecret} onChange={(e) => setClientSecret(e.target.value)} />
        <label htmlFor={`${id}-scope`}>Scope</label>
        <input id={`${id}-scope`} type="text" autoComplete="off" spellCheck={false} value={fields.scope} onChange={(e) => set({ scope: e.target.value })} />
        <label htmlFor={`${id}-method`}>Client Authentication</label>
        <select id={`${id}-method`} value={fields.clientAuth} onChange={(e) => set({ clientAuth: e.target.value as 'basic' | 'body' })}>
          <option value="basic">Send as Basic Auth header</option>
          <option value="body">Send client credentials in body</option>
        </select>
      </div>
      <label className="inline">
        <input type="checkbox" checked={useIdToken} onChange={(e) => setUseIdToken(e.target.checked)} />
        Use the ID token instead of the access token
      </label>
      <div>
        <button type="button" className="button button-quiet" disabled={busy || !fields.authUrl || !fields.tokenUrl || !fields.clientId} onClick={() => void login()}>
          Get token
        </button>
        {status && (
          <span className="help" role="status">
            {' '}
            {status}
          </span>
        )}
      </div>
    </details>
  );
}

/** Auth and headers. Secrets never come back from the backend. */
export function Credentials({ settings, onChange, envSecrets, headersHelp }: Props) {
  const id = useId();
  const set = (change: Partial<Settings>) => onChange({ ...settings, ...change });
  const secret = settings.secret;
  const setHeader = (i: number, change: Partial<HeaderSetting>) =>
    set({ headers: settings.headers.map((h, j) => (j === i ? { ...h, ...change } : h)) });

  return (
    <>
      <div className="fields">
        <label htmlFor={`${id}-auth`}>Auth</label>
        <select
          id={`${id}-auth`}
          value={settings.authType}
          onChange={(e) => set({ authType: e.target.value as AuthType, secret: emptySecret })}
        >
          {(Object.keys(authLabels) as AuthType[]).map((t) => (
            <option key={t} value={t}>
              {authLabels[t]}
            </option>
          ))}
        </select>
        {settings.authType === 'basic' && (
          <>
            <label htmlFor={`${id}-user`}>Username</label>
            <input id={`${id}-user`} type="text" autoComplete="off" value={settings.username} onChange={(e) => set({ username: e.target.value })} />
          </>
        )}
        {settings.authType === 'apiKey' && (
          <>
            <label htmlFor={`${id}-header`}>Header</label>
            <input
              id={`${id}-header`}
              type="text"
              autoComplete="off"
              spellCheck={false}
              value={settings.apiKeyHeader}
              onChange={(e) => set({ apiKeyHeader: e.target.value })}
            />
          </>
        )}
        {settings.authType !== 'none' && (
          <>
            <label htmlFor={`${id}-source`}>{settings.authType === 'basic' ? 'Password from' : 'Secret from'}</label>
            <select
              id={`${id}-source`}
              value={secret.source}
              onChange={(e) => set({ secret: { source: e.target.value as 'value' | 'env', value: '' } })}
            >
              <option value="value">Value, kept in the inspector's memory</option>
              {(envSecrets || secret.source === 'env') && <option value="env">Environment variable of the inspector</option>}
            </select>
            <label htmlFor={`${id}-secret`}>{secret.source === 'env' ? 'Variable' : 'Value'}</label>
            <input
              id={`${id}-secret`}
              type={secret.source === 'env' ? 'text' : 'password'}
              autoComplete="off"
              spellCheck={false}
              placeholder={
                secret.lost ? 'Enter it again' : secret.masked && secret.source === 'value' ? `Stored: ${secret.masked}` : secret.source === 'env' ? 'AGENT_TOKEN' : ''
              }
              value={secret.value}
              onChange={(e) => set({ secret: { ...secret, value: e.target.value } })}
            />
          </>
        )}
      </div>

      {settings.authType === 'bearer' && (
        <OAuthLogin onToken={(token) => set({ secret: { source: 'value', value: token } })} />
      )}

      <h4 id={`${id}-headers`}>Headers</h4>
      <p className="help">{headersHelp}</p>
      {settings.headers.length > 0 && (
        <ul className="header-list" aria-labelledby={`${id}-headers`}>
          {settings.headers.map((h, i) => (
            <li key={i}>
              <input
                type="text"
                aria-label={`Header ${i + 1} name`}
                placeholder="Name"
                autoComplete="off"
                spellCheck={false}
                value={h.name}
                onChange={(e) => setHeader(i, { name: e.target.value })}
              />
              <input
                type={h.secret ? 'password' : 'text'}
                aria-label={`Header ${i + 1} value`}
                placeholder={h.lost ? 'Enter it again' : h.masked ? `Stored: ${h.masked}` : 'Value'}
                autoComplete="off"
                spellCheck={false}
                value={h.value}
                onChange={(e) => setHeader(i, { value: e.target.value })}
              />
              <label className="inline">
                <input
                  type="checkbox"
                  checked={h.secret}
                  onChange={(e) => setHeader(i, { secret: e.target.checked, ref: undefined, masked: undefined })}
                />
                Secret
              </label>
              <button
                type="button"
                className="icon-button"
                aria-label={`Remove header ${h.name || i + 1}`}
                onClick={() => set({ headers: settings.headers.filter((_, j) => j !== i) })}
              >
                ×
              </button>
            </li>
          ))}
        </ul>
      )}
      <button type="button" className="button button-quiet" onClick={() => set({ headers: [...settings.headers, { name: '', value: '', secret: false }] })}>
        Add header
      </button>
    </>
  );
}
