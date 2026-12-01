'use client';

import React from 'react';
import * as Accordion from '@radix-ui/react-accordion';
import * as Tooltip from '@radix-ui/react-tooltip';
import { ChevronDown, Info } from 'lucide-react';
import { Cvss31Metrics } from '@vulnops/cvss-engine';

interface MetricOption {
  value: string;
  label: string;
  hint: string;
}

interface MetricGroup {
  key: keyof Cvss31Metrics;
  title: string;
  description: string;
  highlightAmberOnHigh?: boolean;
  options: MetricOption[];
}

const BASE_GROUPS: MetricGroup[] = [
  {
    key: 'AV',
    title: 'Attack Vector (AV)',
    description: 'Context by which vulnerability exploitation is possible.',
    options: [
      { value: 'N', label: 'شبكة · Network', hint: 'Remotely exploitable across OSI Layer 3+ (0.85)' },
      { value: 'A', label: 'مجاور · Adjacent', hint: 'Same shared physical or logical network (0.62)' },
      { value: 'L', label: 'محلي · Local', hint: 'Requires local shell/file access or user action (0.55)' },
      { value: 'P', label: 'فيزيائي · Physical', hint: 'Requires physical interaction with target (0.20)' },
    ],
  },
  {
    key: 'AC',
    title: 'Attack Complexity (AC)',
    description: 'Conditions beyond attacker control required to exploit.',
    options: [
      { value: 'L', label: 'منخفضة · Low', hint: 'No specialized access conditions exist (0.77)' },
      { value: 'H', label: 'عالية · High', hint: 'Requires race condition or specific config (0.44)' },
    ],
  },
  {
    key: 'PR',
    title: 'Privileges Required (PR)',
    description: 'Level of privileges an attacker must possess before exploiting.',
    options: [
      { value: 'N', label: 'بلا · None', hint: 'Unauthenticated attacker (0.85)' },
      { value: 'L', label: 'منخفضة · Low', hint: 'Basic user privileges required (0.62 / 0.68 S:C)' },
      { value: 'H', label: 'عالية · High', hint: 'Administrative privileges required (0.27 / 0.50 S:C)' },
    ],
  },
  {
    key: 'UI',
    title: 'User Interaction (UI)',
    description: 'Whether a separate human user must participate.',
    options: [
      { value: 'N', label: 'لا يوجد · None', hint: 'Exploited without any user interaction (0.85)' },
      { value: 'R', label: 'مطلوب · Required', hint: 'Victim must take action e.g. click link (0.62)' },
    ],
  },
  {
    key: 'S',
    title: 'Scope (S)',
    description: 'Whether vulnerability impacts resources beyond its security scope.',
    options: [
      { value: 'U', label: 'غير متغير · Unchanged', hint: 'Impacts only the vulnerable authorization authority' },
      { value: 'C', label: 'متغير · Changed', hint: 'Impacts resources managed by another authority (1.08x)' },
    ],
  },
  {
    key: 'C',
    title: 'Confidentiality (C)',
    description: 'Impact to confidentiality of information resources.',
    highlightAmberOnHigh: true,
    options: [
      { value: 'N', label: 'بلا · None', hint: 'No loss of confidentiality (0.00)' },
      { value: 'L', label: 'منخفضة · Low', hint: 'Some restricted data disclosed (0.22)' },
      { value: 'H', label: 'عالية · High', hint: 'Total or critical data disclosure (0.56)' },
    ],
  },
  {
    key: 'I',
    title: 'Integrity (I)',
    description: 'Impact to trustworthiness and veracity of information.',
    highlightAmberOnHigh: true,
    options: [
      { value: 'N', label: 'بلا · None', hint: 'No loss of integrity (0.00)' },
      { value: 'L', label: 'منخفضة · Low', hint: 'Limited data modification possible (0.22)' },
      { value: 'H', label: 'عالية · High', hint: 'Complete loss of integrity/protection (0.56)' },
    ],
  },
  {
    key: 'A',
    title: 'Availability (A)',
    description: 'Impact to accessibility of the impacted component.',
    highlightAmberOnHigh: true,
    options: [
      { value: 'N', label: 'بلا · None', hint: 'No impact to availability (0.00)' },
      { value: 'L', label: 'منخفضة · Low', hint: 'Reduced performance or intermittent outage (0.22)' },
      { value: 'H', label: 'عالية · High', hint: 'Total denial of service / shutdown (0.56)' },
    ],
  },
];

const TEMPORAL_GROUPS: MetricGroup[] = [
  {
    key: 'E',
    title: 'Exploit Code Maturity (E)',
    description: 'Likelihood based on current state of exploit techniques.',
    options: [
      { value: 'X', label: 'Not Defined', hint: 'Skip metric (1.00)' },
      { value: 'U', label: 'Unproven', hint: 'No exploit code available (0.91)' },
      { value: 'P', label: 'PoC', hint: 'Proof-of-concept exists (0.94)' },
      { value: 'F', label: 'Functional', hint: 'Functional exploit available (0.97)' },
      { value: 'H', label: 'High', hint: 'Autonomous / reliable exploit (1.00)' },
    ],
  },
  {
    key: 'RL',
    title: 'Remediation Level (RL)',
    description: 'Availability of official patches or workarounds.',
    options: [
      { value: 'X', label: 'Not Defined', hint: 'Skip metric (1.00)' },
      { value: 'O', label: 'Official Fix', hint: 'Vendor patch released (0.95)' },
      { value: 'T', label: 'Temporary Fix', hint: 'Official workaround (0.96)' },
      { value: 'W', label: 'Workaround', hint: 'Unofficial mitigation (0.97)' },
      { value: 'U', label: 'Unavailable', hint: 'No solution available (1.00)' },
    ],
  },
  {
    key: 'RC',
    title: 'Report Confidence (RC)',
    description: 'Degree of confidence in technical details of the finding.',
    options: [
      { value: 'X', label: 'Not Defined', hint: 'Skip metric (1.00)' },
      { value: 'U', label: 'Unknown', hint: 'Unconfirmed report (0.92)' },
      { value: 'R', label: 'Reasonable', hint: 'Significant details published (0.96)' },
      { value: 'C', label: 'Confirmed', hint: 'Reproduced & verified (1.00)' },
    ],
  },
];

const ENV_GROUPS: MetricGroup[] = [
  {
    key: 'CR',
    title: 'Confidentiality Req (CR)',
    description: 'Client business criticality of confidentiality.',
    options: [
      { value: 'X', label: 'Not Defined', hint: 'Default (1.0)' },
      { value: 'L', label: 'Low', hint: 'Limited impact (0.5)' },
      { value: 'M', label: 'Medium', hint: 'Serious impact (1.0)' },
      { value: 'H', label: 'High', hint: 'Catastrophic impact (1.5)' },
    ],
  },
  {
    key: 'IR',
    title: 'Integrity Req (IR)',
    description: 'Client business criticality of integrity.',
    options: [
      { value: 'X', label: 'Not Defined', hint: 'Default (1.0)' },
      { value: 'L', label: 'Low', hint: 'Limited impact (0.5)' },
      { value: 'M', label: 'Medium', hint: 'Serious impact (1.0)' },
      { value: 'H', label: 'High', hint: 'Catastrophic impact (1.5)' },
    ],
  },
  {
    key: 'AR',
    title: 'Availability Req (AR)',
    description: 'Client business criticality of availability.',
    options: [
      { value: 'X', label: 'Not Defined', hint: 'Default (1.0)' },
      { value: 'L', label: 'Low', hint: 'Limited impact (0.5)' },
      { value: 'M', label: 'Medium', hint: 'Serious impact (1.0)' },
      { value: 'H', label: 'High', hint: 'Catastrophic impact (1.5)' },
    ],
  },
  {
    key: 'MS',
    title: 'Modified Scope (MS)',
    description: 'Override Scope for client architecture.',
    options: [
      { value: 'X', label: 'Not Defined', hint: 'Inherit Base Scope' },
      { value: 'U', label: 'Unchanged', hint: 'Override to Unchanged' },
      { value: 'C', label: 'Changed', hint: 'Override to Changed' },
    ],
  },
];

function MetricRow({
  group,
  value,
  disabled,
  onChange,
}: {
  group: MetricGroup;
  value: string;
  disabled?: boolean;
  onChange: (key: keyof Cvss31Metrics, val: string) => void;
}) {
  return (
    <div className="space-y-1.5">
      <div className="flex items-center gap-1.5">
        <span className="text-xs font-bold text-ink-primary">{group.title}</span>
        <Tooltip.Root>
          <Tooltip.Trigger asChild>
            <button type="button" className="text-ink-secondary hover:text-brand">
              <Info className="h-3.5 w-3.5" />
            </button>
          </Tooltip.Trigger>
          <Tooltip.Portal>
            <Tooltip.Content
              sideOffset={6}
              className="z-50 max-w-xs rounded-lg bg-[#0B1220] px-2.5 py-1.5 text-[11px] text-white shadow-lg"
            >
              {group.description}
            </Tooltip.Content>
          </Tooltip.Portal>
        </Tooltip.Root>
      </div>

      {/* Rounded-full Segmented Pill Track (Images 8 & 10) */}
      <div className="inline-flex flex-wrap gap-1 rounded-full border border-border/80 bg-subtle p-1">
        {group.options.map((opt) => {
          const selected = value === opt.value;
          const isAmberHighlight = selected && group.highlightAmberOnHigh && opt.value === 'H';

          const activeClasses = isAmberHighlight
            ? 'bg-[#0F766E] text-white shadow-sm dark:bg-[#F59E0B] dark:text-[#1A1002] dark:shadow-[0_0_16px_rgba(245,158,11,0.45)]'
            : 'bg-[#0F766E] text-white shadow-sm dark:bg-[#06B6D4] dark:text-[#04141C] dark:shadow-[0_0_16px_rgba(34,211,238,0.45)]';

          return (
            <Tooltip.Root key={opt.value}>
              <Tooltip.Trigger asChild>
                <button
                  type="button"
                  disabled={disabled}
                  onClick={() => onChange(group.key, opt.value)}
                  className={`rounded-full px-3 py-1 text-[11px] font-bold transition ${
                    selected
                      ? activeClasses
                      : 'text-ink-secondary hover:bg-surface/80 hover:text-ink-primary'
                  } disabled:cursor-not-allowed disabled:opacity-60`}
                >
                  {opt.label}
                </button>
              </Tooltip.Trigger>
              <Tooltip.Portal>
                <Tooltip.Content
                  sideOffset={5}
                  className="z-50 max-w-xs rounded-lg bg-[#0B1220] px-2.5 py-1 text-[11px] text-white shadow-lg"
                >
                  {opt.hint}
                </Tooltip.Content>
              </Tooltip.Portal>
            </Tooltip.Root>
          );
        })}
      </div>
    </div>
  );
}

export function CvssCalculatorWidget({
  metrics,
  disabled,
  onChange,
}: {
  metrics: Cvss31Metrics;
  disabled?: boolean;
  onChange: (next: Cvss31Metrics) => void;
}) {
  function handleMetricChange(key: keyof Cvss31Metrics, val: string) {
    onChange({
      ...metrics,
      [key]: val,
    } as Cvss31Metrics);
  }

  return (
    <Tooltip.Provider delayDuration={150}>
      <div className="space-y-4 rounded-2xl border border-border bg-surface p-5 shadow-card">
        <div className="flex items-center justify-between border-b border-border pb-3">
          <div>
            <h3 className="font-display text-sm font-extrabold text-ink-primary">
              حاسبة CVSS v3.1 التفاعلية
            </h3>
            <p className="text-xs text-ink-secondary">
              FIRST.org Base, Temporal &amp; Environmental scoring (Server-Verified)
            </p>
          </div>
          <span className="rounded-full bg-brand-soft px-3 py-1 font-mono-audit text-[11px] font-bold text-brand">
            CVSS v3.1
          </span>
        </div>

        {/* 8 Required Base Metrics */}
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {BASE_GROUPS.map((group) => (
            <MetricRow
              key={group.key}
              group={group}
              value={String(metrics[group.key] ?? 'N')}
              disabled={disabled}
              onChange={handleMetricChange}
            />
          ))}
        </div>

        {/* Collapsible Temporal & Environmental Accordion */}
        <Accordion.Root
          type="multiple"
          className="divide-y divide-border overflow-hidden rounded-xl border border-border"
        >
          <Accordion.Item value="temporal">
            <Accordion.Header>
              <Accordion.Trigger className="group flex w-full items-center justify-between bg-subtle/60 px-4 py-2.5 text-start text-xs font-bold text-ink-primary hover:bg-subtle">
                <span>المقاييس الزمنية · Temporal Metrics (اختياري — E, RL, RC)</span>
                <ChevronDown className="h-4 w-4 text-ink-secondary transition-transform group-data-[state=open]:rotate-180" />
              </Accordion.Trigger>
            </Accordion.Header>
            <Accordion.Content className="grid grid-cols-1 gap-3.5 p-4 md:grid-cols-2">
              {TEMPORAL_GROUPS.map((group) => (
                <MetricRow
                  key={group.key}
                  group={group}
                  value={String(metrics[group.key] ?? 'X')}
                  disabled={disabled}
                  onChange={handleMetricChange}
                />
              ))}
            </Accordion.Content>
          </Accordion.Item>

          <Accordion.Item value="environmental">
            <Accordion.Header>
              <Accordion.Trigger className="group flex w-full items-center justify-between bg-subtle/60 px-4 py-2.5 text-start text-xs font-bold text-ink-primary hover:bg-subtle">
                <span>المقاييس البيئية · Environmental Metrics (اختياري — CR, IR, AR, MS)</span>
                <ChevronDown className="h-4 w-4 text-ink-secondary transition-transform group-data-[state=open]:rotate-180" />
              </Accordion.Trigger>
            </Accordion.Header>
            <Accordion.Content className="grid grid-cols-1 gap-3.5 p-4 md:grid-cols-2">
              {ENV_GROUPS.map((group) => (
                <MetricRow
                  key={group.key}
                  group={group}
                  value={String(metrics[group.key] ?? 'X')}
                  disabled={disabled}
                  onChange={handleMetricChange}
                />
              ))}
            </Accordion.Content>
          </Accordion.Item>
        </Accordion.Root>
      </div>
    </Tooltip.Provider>
  );
}
