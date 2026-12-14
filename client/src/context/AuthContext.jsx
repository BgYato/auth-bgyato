import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { api, onUnauthorized } from '../api/client.js';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [session, setSession] = useState(undefined); // undefined = comprobando

  useEffect(() => {
    api.get('/auth/me').then(setSession).catch(() => setSession(null));
    onUnauthorized(() => setSession(null));
  }, []);

  /**
   * Devuelve el segundo paso si hace falta: `{ otpRequired, challengeId, email }` (código por correo)
   * o `{ mfaRequired, mfaToken, emailFallback }` (app autenticadora).
   */
  const login = useCallback(async (username, password) => {
    const result = await api.post('/auth/login', { username, password });
    if (result.otpRequired || result.mfaRequired) return result;
    setSession(result);
    return null;
  }, []);

  const verifyOtp = useCallback(async (challengeId, code, trustDevice = false) => {
    setSession(await api.post('/auth/otp/verify', { challengeId, code, trustDevice }));
  }, []);

  /** `code`: 6 dígitos de la app o un código de recuperación. */
  const verifyMfa = useCallback(async (mfaToken, code, trustDevice = false) => {
    setSession(await api.post('/auth/mfa/verify', { mfaToken, code, trustDevice }));
  }, []);

  const logout = useCallback(async () => {
    await api.post('/auth/logout').catch(() => {});
    setSession(null);
  }, []);

  const refresh = useCallback(async () => setSession(await api.get('/auth/me')), []);

  const value = useMemo(
    () => ({ session, setSession, login, verifyOtp, verifyMfa, logout, refresh, isAdmin: session?.role === 'superadmin' }),
    [session, login, verifyOtp, verifyMfa, logout, refresh],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export const useAuth = () => useContext(AuthContext);
