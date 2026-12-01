import { SharedReportRouteView } from '@/components/routes/SharedReportRouteView';

export function generateStaticParams() {
  return [{ token: 'demo-fintrust-q4-2026-report-token' }];
}

export default function SharedReportPasscodeGatePage() {
  return <SharedReportRouteView />;
}
