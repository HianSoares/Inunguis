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
}

export interface ReadinessResult {
  httpStatus: number;
  correlationId: string | null;
  data: ReadinessResponse;
}
