import { DashboardRouteView } from '@/components/routes/AssessmentRouteViews';

export function generateStaticParams() {
  return [{ assessmentId: 'asmt_demo_fintrust_q4' }];
}

export default function AssessmentDashboardPage() {
  return <DashboardRouteView />;
}
