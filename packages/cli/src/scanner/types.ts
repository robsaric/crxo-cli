import type {
  AiTrustManifest,
  CrxoRuleFinding,
  DetectedMcpServer,
  DetectedSubprocessor,
} from '@crxo/schema';

export interface CrxoProjectConfig {
  organizationName?: string;
  projectSlug?: string;
  dataResidency?: {
    primaryRegion?: string;
    aiInferenceRegion?: string;
  };
  llmPolicies?: {
    zeroDataRetention?: boolean;
    trainingOptOut?: boolean;
    commercialApiOnly?: boolean;
    promptLoggingRedacted?: boolean;
  };
  dataDisposal?: {
    ephemeralPreviewTtlHours?: number;
    customerDeletionSlaDays?: number;
    cascadeDeleteEnabled?: boolean;
  };
  subprocessorDisclosures?: Array<{
    name: string;
    category?: DetectedSubprocessor['category'];
    declaredRegion?: string;
    zeroDataRetentionVerified?: boolean;
    trainingOptOutVerified?: boolean;
  }>;
  mcpAllowlist?: string[];
  agentKillSwitch?: {
    flagOrEnv: string;
    playbookPath?: string;
  };
  governance2027?: Record<
    string,
    {
      score: 0 | 1 | 2;
      evidenceNote: string;
    }
  >;
}

export interface RepoTextFile {
  relPath: string;
  content: string;
}

export interface ScannedRepoContext {
  rootDir: string;
  gitCommitSha: string;
  provenance: NonNullable<AiTrustManifest['crxo']['provenance']>;
  gitBranch?: string;
  repoIdentifier?: string;
  projectName: string;
  projectVersion?: string;
  crxoConfig?: CrxoProjectConfig;
  allRelPaths: string[];
  packageJsonFiles: Array<{ relPath: string; parsed: Record<string, unknown> }>;
  pythonDepFiles: RepoTextFile[];
  rustDepFiles: RepoTextFile[];
  sourceFiles: RepoTextFile[];
  mcpConfigFiles: RepoTextFile[];
  agentConfigFiles: RepoTextFile[];
  agentSkillFiles: RepoTextFile[];
  sqlMigrationFiles: RepoTextFile[];
  schemaFiles: RepoTextFile[];
  webhookRouteFiles: RepoTextFile[];
  apiRouteFiles: RepoTextFile[];
  iacAndRegionFiles: RepoTextFile[];
  gitignoreFile?: RepoTextFile;
  envExampleFiles: RepoTextFile[];
  agentIgnoreFiles: RepoTextFile[];
  lockfiles: string[];
  wellKnownFiles: string[];
}

export interface SnykAgentScanSummary {
  ingested: boolean;
  sourceFile: string;
  scannedServers: number;
  issueCount: number;
  criticalOrHighCount: number;
  summaryLines: string[];
}

export interface PromptfooEvalSummary {
  ingested: boolean;
  sourceFile: string;
  totalTests: number;
  passedCount: number;
  failedCount: number;
  pluginIds: string[];
}

export interface ExternalSarifSummary {
  ingested: boolean;
  sourceFile: string;
  toolNames: string[];
  totalResults: number;
  errorCount: number;
  warningCount: number;
  noteCount: number;
  summaryLines: string[];
}

export interface AuditRunResult {
  manifest: AiTrustManifest;
  findings: CrxoRuleFinding[];
  subprocessors: DetectedSubprocessor[];
  mcpServers: DetectedMcpServer[];
  hasB2BSaasMarkers: boolean;
  durationMs: number;
  snykSummary?: SnykAgentScanSummary;
  promptfooSummary?: PromptfooEvalSummary;
  sarifSummary?: ExternalSarifSummary;
  governance2027?: CrxoProjectConfig['governance2027'];
}
