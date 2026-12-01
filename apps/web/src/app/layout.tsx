import type { Metadata } from 'next';
import { IBM_Plex_Sans_Arabic, JetBrains_Mono, Plus_Jakarta_Sans } from 'next/font/google';
import { AuthProvider } from '@/lib/auth-context';
import { ClientIntlProvider } from '@/lib/intl-provider';
import '@/styles/tokens.css';

// Approved Typography Stack (Image #11):
// Arabic: IBM Plex Sans Arabic | English: Plus Jakarta Sans | Code & CVSS: JetBrains Mono
const ibmPlexArabic = IBM_Plex_Sans_Arabic({
  subsets: ['arabic', 'latin'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-ibm-plex-arabic',
});

const plusJakarta = Plus_Jakarta_Sans({
  subsets: ['latin'],
  weight: ['400', '500', '600', '700', '800'],
  variable: '--font-plus-jakarta',
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ['latin'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-jetbrains-mono',
});

export const metadata: Metadata = {
  title: 'VulnOps Audit | OWASP Top 10 & CVSS v3.1 Platform',
  description: 'Executive Vulnerability Assessment & Reporting Platform',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html
      lang="ar"
      dir="rtl"
      suppressHydrationWarning
      className={`${ibmPlexArabic.variable} ${plusJakarta.variable} ${jetbrainsMono.variable}`}
    >
      <body className="font-arabic bg-canvas text-ink-primary antialiased">
        <ClientIntlProvider>
          <AuthProvider>{children}</AuthProvider>
        </ClientIntlProvider>
      </body>
    </html>
  );
}
