import type { Metadata } from 'next';
import { JetBrains_Mono, Readex_Pro } from 'next/font/google';
import { AuthProvider } from '@/lib/auth-context';
import { ClientIntlProvider } from '@/lib/intl-provider';
import '@/styles/tokens.css';

// Typography Stack:
// Arabic & English: Readex Pro | Code & CVSS: JetBrains Mono
const readexPro = Readex_Pro({
  subsets: ['arabic', 'latin'],
  variable: '--font-readex-pro',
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
      className={`${readexPro.variable} ${jetbrainsMono.variable}`}
    >
      <body className="font-sans bg-canvas text-ink-primary antialiased">
        <ClientIntlProvider>
          <AuthProvider>{children}</AuthProvider>
        </ClientIntlProvider>
      </body>
    </html>
  );
}
