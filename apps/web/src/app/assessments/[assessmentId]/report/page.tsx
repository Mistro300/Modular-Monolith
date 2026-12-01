import { ReportRouteView } from '@/components/routes/AssessmentRouteViews';

export function generateStaticParams() {
  return [{ assessmentId: 'asmt_demo_fintrust_q4' }];
}

export default function AssessmentReportPage() {
  return <ReportRouteView />;
}
