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
  options: MetricOption[];
}

const BASE_GROUPS: MetricGroup[] = [
  {
    key: 'AV',
    title: 'Attack Vector (AV)',
    description: 'Context by which vulnerability exploitation is possible.',
    options: [
      { value: 'N', label: 'Network (N)', hint: 'Remotely exploitable across OSI Layer 3+ (0.85)' },
      { value: 'A', label: 'Adjacent (A)', hint: 'Same shared physical or logical network (0.62)' },
      { value: 'L', label: 'Local (L)', hint: 'Requires local shell/file access or user action (0.55)' },
      { value: 'P', label: 'Physical (P)', hint: 'Requires physical interaction with target (0.20)' },
    ],
  },
  {
    key: 'AC',
    title: 'Attack Complexity (AC)',
    description: 'Conditions beyond attacker control required to exploit.',
    options: [
      { value: 'L', label: 'Low (L)', hint: 'No specialized access conditions exist (0.77)' },
      { value: 'H', label: 'High (H)', hint: 'Requires race condition or specific config (0.44)' },
    ],
  },
  {
    key: 'PR',
    title: 'Privileges Required (PR)',
    description: 'Level of privileges an attacker must possess before exploiting.',
    options: [
      { value: 'N', label: 'None (N)', hint: 'Unauthenticated attacker (0.85)' },
      { value: 'L', label: 'Low (L)', hint: 'Basic user privileges required (0.62 / 0.68 S:C)' },
      { value: 'H', label: 'High (H)', hint: 'Administrative privileges required (0.27 / 0.50 S:C)' },
    ],
  },
  {
    key: 'UI',
    title: 'User Interaction (UI)',
    description: 'Whether a separate human user must participate.',
    options: [
      { value: 'N', label: 'None (N)', hint: 'Exploited without any user interaction (0.85)' },
      { value: 'R', label: 'Required (R)', hint: 'Victim must take action e.g. click link (0.62)' },
    ],
  },
  {
    key: 'S',
    title: 'Scope (S)',
    description: 'Whether vulnerability impacts resources beyond its security scope.',
    options: [
      { value: 'U', label: 'Unchanged (U)', hint: 'Impacts only the vulnerable authorization authority' },
      { value: 'C', label: 'Changed (C)', hint: 'Impacts resources managed by another authority (1.08x)' },
    ],
  },
  {
    key: 'C',
    title: 'Confidentiality (C)',
    description: 'Impact to confidentiality of information resources.',
    options: [
      { value: 'N', label: 'None (N)', hint: 'No loss of confidentiality (0.00)' },
      { value: 'L', label: 'Low (L)', hint: 'Some restricted data disclosed (0.22)' },
      { value: 'H', label: 'High (H)', hint: 'Total or critical data disclosure (0.56)' },
    ],
  },
  {
    key: 'I',
    title: 'Integrity (I)',
    description: 'Impact to trustworthiness and veracity of information.',
    options: [
      { value: 'N', label: 'None (N)', hint: 'No loss of integrity (0.00)' },
      { value: 'L', label: 'Low (L)', hint: 'Limited data modification possible (0.22)' },
      { value: 'H', label: 'High (H)', hint: 'Complete loss of integrity/protection (0.56)' },
    ],
  },
  {
    key: 'A',
    title: 'Availability (A)',
    description: 'Impact to accessibility of the impacted component.',
    options: [
      { value: 'N', label: 'None (N)', hint: 'No impact to availability (0.00)' },
      { value: 'L', label: 'Low (L)', hint: 'Reduced performance or intermittent outage (0.22)' },
      { value: 'H', label: 'High (H)', hint: 'Total denial of service / shutdown (0.56)' },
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
        <span className="text-xs font-semibold text-ink-primary">{group.title}</span>
        <Tooltip.Root>
          <Tooltip.Trigger asChild>
            <button type="button" className="text-ink-secondary hover:text-brand">
              <Info className="h-3.5 w-3.5" />
            </button>
          </Tooltip.Trigger>
          <Tooltip.Portal>
            <Tooltip.Content
              sideOffset={6}
              className="z-50 max-w-xs rounded-md bg-ink-primary px-2.5 py-1.5 text-[11px] text-surface shadow-md"
            >
              {group.description}
            </Tooltip.Content>
          </Tooltip.Portal>
        </Tooltip.Root>
      </div>

      <div className="flex flex-wrap gap-1.5">
        {group.options.map((opt) => {
          const selected = value === opt.value;
          return (
            <Tooltip.Root key={opt.value}>
              <Tooltip.Trigger asChild>
                <button
                  type="button"
                  disabled={disabled}
                  onClick={() => onChange(group.key, opt.value)}
                  className={`rounded-md border px-2.5 py-1.5 text-xs font-medium transition ${
                    selected
                      ? 'border-brand bg-brand text-white shadow-xs'
                      : 'border-border bg-canvas text-ink-secondary hover:border-brand/60 hover:text-ink-primary'
                  } disabled:cursor-not-allowed disabled:opacity-60`}
                >
                  {opt.label}
                </button>
              </Tooltip.Trigger>
              <Tooltip.Portal>
                <Tooltip.Content
                  sideOffset={5}
                  className="z-50 max-w-xs rounded bg-ink-primary px-2 py-1 text-[11px] text-surface shadow"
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
      <div className="space-y-4 rounded-lg border border-border bg-surface p-4">
        <div className="flex items-center justify-between border-b border-border pb-2.5">
          <div>
            <h3 className="font-display text-sm font-bold text-ink-primary">
              Interactive CVSS v3.1 Calculator
            </h3>
            <p className="text-xs text-ink-secondary">
              FIRST.org Base, Temporal &amp; Environmental scoring (Server-Verified)
            </p>
          </div>
          <span className="rounded bg-brand-soft px-2 py-0.5 font-mono-audit text-[11px] font-bold text-brand">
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
        <Accordion.Root type="multiple" className="divide-y divide-border rounded-md border border-border">
          <Accordion.Item value="temporal">
            <Accordion.Header>
              <Accordion.Trigger className="group flex w-full items-center justify-between bg-subtle/50 px-3.5 py-2.5 text-start text-xs font-semibold text-ink-primary hover:bg-subtle">
                <span>Temporal Score Metrics (Optional — E, RL, RC)</span>
                <ChevronDown className="h-4 w-4 text-ink-secondary transition-transform group-data-[state=open]:rotate-180" />
              </Accordion.Trigger>
            </Accordion.Header>
            <Accordion.Content className="grid grid-cols-1 gap-3.5 p-3.5 md:grid-cols-2">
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
              <Accordion.Trigger className="group flex w-full items-center justify-between bg-subtle/50 px-3.5 py-2.5 text-start text-xs font-semibold text-ink-primary hover:bg-subtle">
                <span>Environmental Score Metrics (Optional — CR, IR, AR, MS)</span>
                <ChevronDown className="h-4 w-4 text-ink-secondary transition-transform group-data-[state=open]:rotate-180" />
              </Accordion.Trigger>
            </Accordion.Header>
            <Accordion.Content className="grid grid-cols-1 gap-3.5 p-3.5 md:grid-cols-2">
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
