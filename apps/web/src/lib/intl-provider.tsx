'use client';

import React, { createContext, useContext, useEffect, useState } from 'react';
import { NextIntlClientProvider } from 'next-intl';
import arMessages from '../../messages/ar.json';
import enMessages from '../../messages/en.json';

type AppLocale = 'ar' | 'en';

interface LocaleContextValue {
  locale: AppLocale;
  setLocale: (next: AppLocale) => void;
}

const LocaleContext = createContext<LocaleContextValue>({
  locale: 'ar',
  setLocale: () => {},
});

const MESSAGES: Record<AppLocale, typeof arMessages> = {
  ar: arMessages,
  en: enMessages,
};

export function ClientIntlProvider({ children }: { children: React.ReactNode }) {
  const [locale, setLocaleState] = useState<AppLocale>('ar');

  useEffect(() => {
    const match = document.cookie.match(/(?:^|;\s*)vulnops_locale=(ar|en)/);
    const saved = (match?.[1] as AppLocale | undefined) ?? 'ar';
    setLocaleState(saved);
    document.documentElement.lang = saved;
    document.documentElement.dir = saved === 'ar' ? 'rtl' : 'ltr';
  }, []);

  function setLocale(next: AppLocale) {
    setLocaleState(next);
    document.cookie = `vulnops_locale=${next}; path=/; max-age=31536000; SameSite=Lax`;
    document.documentElement.lang = next;
    document.documentElement.dir = next === 'ar' ? 'rtl' : 'ltr';
  }

  return (
    <LocaleContext.Provider value={{ locale, setLocale }}>
      <NextIntlClientProvider locale={locale} messages={MESSAGES[locale]} timeZone="Africa/Cairo">
        {children}
      </NextIntlClientProvider>
    </LocaleContext.Provider>
  );
}

export function useAppLocale() {
  return useContext(LocaleContext);
}
