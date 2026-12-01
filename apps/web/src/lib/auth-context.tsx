'use client';

import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { AuthUserProfile, GlobalRole } from '@vulnops/shared-types';
import { apiFetch, setAccessToken } from './api-client';

interface AuthContextValue {
  user: AuthUserProfile | null;
  loading: boolean;
  isClientViewer: boolean;
  login: (email: string, password: string) => Promise<{ mfaRequired: boolean; mfaPendingToken?: string }>;
  verifyMfaLogin: (mfaPendingToken: string, totpCode: string) => Promise<void>;
  logout: () => Promise<void>;
  refreshSession: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<AuthUserProfile | null>(null);
  const [loading, setLoading] = useState(true);

  const refreshSession = useCallback(async () => {
    try {
      const refreshed = await apiFetch<{ accessToken: string; user: AuthUserProfile }>(
        '/auth/refresh',
        { method: 'POST', skipAuthRefresh: true },
      );
      setAccessToken(refreshed.accessToken);
      setUser(refreshed.user);
    } catch {
      setAccessToken(null);
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshSession();
  }, [refreshSession]);

  const login = useCallback(async (email: string, password: string) => {
    const res = await apiFetch<
      | { mfaRequired: true; mfaPendingToken: string }
      | { mfaRequired: false; accessToken: string; user: AuthUserProfile }
    >('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
      skipAuthRefresh: true,
    });

    if (res.mfaRequired) {
      return { mfaRequired: true, mfaPendingToken: res.mfaPendingToken };
    }

    setAccessToken(res.accessToken);
    setUser(res.user);
    return { mfaRequired: false };
  }, []);

  const verifyMfaLogin = useCallback(async (mfaPendingToken: string, totpCode: string) => {
    const res = await apiFetch<{ accessToken: string; user: AuthUserProfile }>(
      '/auth/mfa/verify-login',
      {
        method: 'POST',
        body: JSON.stringify({ mfaPendingToken, totpCode }),
        skipAuthRefresh: true,
      },
    );
    setAccessToken(res.accessToken);
    setUser(res.user);
  }, []);

  const logout = useCallback(async () => {
    try {
      await apiFetch('/auth/logout', { method: 'POST', skipAuthRefresh: true });
    } catch {}
    setAccessToken(null);
    setUser(null);
  }, []);

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        isClientViewer: user?.role === GlobalRole.CLIENT,
        login,
        verifyMfaLogin,
        logout,
        refreshSession,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
