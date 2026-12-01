import { EditFindingRouteView } from '@/components/routes/AssessmentRouteViews';

export function generateStaticParams() {
  return [
    { assessmentId: 'asmt_demo_fintrust_q4', findingId: 'fnd_demo_001' },
    { assessmentId: 'asmt_demo_fintrust_q4', findingId: 'fnd_demo_002' },
    { assessmentId: 'asmt_demo_fintrust_q4', findingId: 'fnd_demo_003' },
    { assessmentId: 'asmt_demo_fintrust_q4', findingId: 'fnd_demo_004' },
    { assessmentId: 'asmt_demo_fintrust_q4', findingId: 'fnd_demo_005' },
  ];
}

export default function EditFindingPage() {
  return <EditFindingRouteView />;
}
