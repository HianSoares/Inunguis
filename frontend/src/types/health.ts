export type DependencyHealthState = "ok" | "error";

export interface DependencyStatus {
  postgres: DependencyHealthState;
  redis: DependencyHealthState;
}

export interface ReadinessResponse {
  status: "ready" | "degraded";
  service: string;
  version: string;
  environment: string;
  timestamp: string;
  dependencies: DependencyStatus;
  writeback_enabled?: boolean;
  notifications_enabled?: boolean;
  playbooks_enabled?: boolean;
  playbooks_dry_run?: boolean;
  containment_enabled?: boolean;
}

export interface ReadinessResult {
  httpStatus: number;
  correlationId: string | null;
  data: ReadinessResponse;
}
