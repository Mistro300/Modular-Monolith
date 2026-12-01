import { FindingsListRouteView } from '@/components/routes/FindingsListRouteView';

export function generateStaticParams() {
  return [{ assessmentId: 'asmt_demo_fintrust_q4' }];
}

export default function AssessmentFindingsPage() {
  return <FindingsListRouteView />;
}
