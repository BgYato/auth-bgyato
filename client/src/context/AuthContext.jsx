import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { api, onUnauthorized } from '../api/client.js';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [session, setSession] = useState(undefined); // undefined = comprobando

  useEffect(() => {
    api.get('/auth/me').then(setSession).catch(() => setSession(null));
    onUnauthorized(() => setSession(null));
  }, []);

  /** Devuelve `{ otpRequired, challengeId, email }` si hace falta el segundo paso. */
  const login = useCallback(async (username, password) => {
    const result = await api.post('/auth/login', { username, password });
    if (result.otpRequired) return result;
    setSession(result);
    return null;
  }, []);

  const verifyOtp = useCallback(async (challengeId, code, trustDevice = false) => {
    setSession(await api.post('/auth/otp/verify', { challengeId, code, trustDevice }));
  }, []);

  const logout = useCallback(async () => {
    await api.post('/auth/logout').catch(() => {});
    setSession(null);
  }, []);

  const refresh = useCallback(async () => setSession(await api.get('/auth/me')), []);

  const value = useMemo(
    () => ({ session, setSession, login, verifyOtp, logout, refresh, isAdmin: session?.role === 'superadmin' }),
    [session, login, verifyOtp, logout, refresh],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export const useAuth = () => useContext(AuthContext);
