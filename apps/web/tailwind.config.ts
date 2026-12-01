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
        arabic: ['var(--font-ibm-plex-arabic)', '"IBM Plex Sans Arabic"', 'Tahoma', 'sans-serif'],
        display: ['var(--font-plus-jakarta)', '"Plus Jakarta Sans"', 'var(--font-ibm-plex-arabic)', 'sans-serif'],
        sans: ['var(--font-inter)', 'Inter', 'var(--font-ibm-plex-arabic)', 'sans-serif'],
        mono: ['var(--font-jetbrains-mono)', '"JetBrains Mono"', 'Consolas', 'monospace'],
      },
      maxWidth: {
        report: 'var(--report-sheet-max)',
      },
      width: {
        sidebar: 'var(--sidebar-expanded)',
        'sidebar-collapsed': 'var(--sidebar-collapsed)',
      },
    },
  },
  plugins: [],
};

export default config;
