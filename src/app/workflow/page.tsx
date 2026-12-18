import type { Metadata } from 'next';
import { WorkflowBlueprint } from '@/components/workflow/WorkflowBlueprint';

export const metadata: Metadata = {
  title: 'BlastYAML | Workflow Blueprint & Pre-Merge Defect Ledger',
  description:
    'Multi-lane AI review routing architecture, dependency-cruiser boundaries, self-audit CI preset, and verified pre-merge defect ledger.',
};

export default function WorkflowPage() {
  return <WorkflowBlueprint />;
}
