import type { Config } from 'tailwindcss';

const config: Config = {
  darkMode: 'class',
  content: ['./src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        brand: {
          DEFAULT: 'var(--brand-primary)',
          hover: 'var(--brand-primary-hover)',
          soft: 'var(--brand-primary-soft)',
          accent: 'var(--brand-accent)',
        },
        sidebar: {
          bg: 'var(--sidebar-bg)',
          surface: 'var(--sidebar-surface)',
          border: 'var(--sidebar-border)',
        },
        canvas: 'var(--bg-canvas)',
        surface: 'var(--bg-surface)',
        subtle: 'var(--bg-subtle)',
        border: {
          DEFAULT: 'var(--border-default)',
        },
        ink: {
          primary: 'var(--text-primary)',
          secondary: 'var(--text-secondary)',
        },
        doc: {
          confidentialFg: 'var(--doc-confidential-fg)',
          confidentialBg: 'var(--doc-confidential-bg)',
          tlpAmberFg: 'var(--doc-tlp-amber-fg)',
          tlpAmberBg: 'var(--doc-tlp-amber-bg)',
        },
        severity: {
          criticalFg: 'var(--sev-critical-fg)',
          criticalBg: 'var(--sev-critical-bg)',
          criticalSolidBg: 'var(--sev-critical-solid-bg)',
          criticalSolidFg: 'var(--sev-critical-solid-fg)',
          highFg: 'var(--sev-high-fg)',
          highBg: 'var(--sev-high-bg)',
          mediumFg: 'var(--sev-medium-fg)',
          mediumBg: 'var(--sev-medium-bg)',
          lowFg: 'var(--sev-low-fg)',
          lowBg: 'var(--sev-low-bg)',
          infoFg: 'var(--sev-info-fg)',
          infoBg: 'var(--sev-info-bg)',
        },
        lifecycle: {
          draftFg: 'var(--status-draft-fg)',
          draftBg: 'var(--status-draft-bg)',
          draftBorder: 'var(--status-draft-border)',
          confirmedFg: 'var(--status-confirmed-fg)',
          confirmedBg: 'var(--status-confirmed-bg)',
          remediationFg: 'var(--status-remediation-fg)',
          remediationBg: 'var(--status-remediation-bg)',
          retestFg: 'var(--status-retest-fg)',
          retestBg: 'var(--status-retest-bg)',
          resolvedFg: 'var(--status-resolved-fg)',
          resolvedBg: 'var(--status-resolved-bg)',
          acceptedFg: 'var(--status-accepted-fg)',
          acceptedBg: 'var(--status-accepted-bg)',
        },
      },
      fontFamily: {
        arabic: [
          'var(--font-ibm-plex-arabic)',
          'var(--font-plus-jakarta)',
          '"IBM Plex Sans Arabic"',
          'sans-serif',
        ],
        display: [
          'var(--font-plus-jakarta)',
          'var(--font-ibm-plex-arabic)',
          '"Plus Jakarta Sans"',
          'sans-serif',
        ],
        sans: [
          'var(--font-plus-jakarta)',
          'var(--font-ibm-plex-arabic)',
          '"Plus Jakarta Sans"',
          'sans-serif',
        ],
        mono: ['var(--font-jetbrains-mono)', '"JetBrains Mono"', 'Consolas', 'monospace'],
      },
      maxWidth: {
        report: 'var(--report-sheet-max)',
      },
      width: {
        sidebar: 'var(--sidebar-expanded)',
        'sidebar-collapsed': 'var(--sidebar-collapsed)',
      },
      boxShadow: {
        card: '0 2px 12px -2px rgba(15, 23, 42, 0.06), 0 1px 3px rgba(15, 23, 42, 0.04)',
        'cyber-glow': '0 0 24px -4px rgba(34, 211, 238, 0.25)',
      },
    },
  },
  plugins: [],
};

export default config;
