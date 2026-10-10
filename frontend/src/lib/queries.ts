// TanStack Query hooks: one per API resource, so pages share caching, retries and loading states.
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "./api";
import type {
  AuditEvent,
  DashboardSummary,
  Decision,
  ExceptionState,
  Finding,
  FindingDetail,
  Page,
  PolicyException,
  PolicyOut,
  PolicySummary,
  PolicyValidation,
  PolicyVersion,
  RawScannerOutput,
  Repository,
  Role,
  Scan,
  ScanDetail,
  SystemStatus,
  User,
} from "./types";

export const ROLE_RANK: Record<Role, number> = { developer: 0, reviewer: 1, maintainer: 2, admin: 3 };
export const atLeast = (user: User | undefined, role: Role) => !!user && ROLE_RANK[user.role] >= ROLE_RANK[role];

function qs(params: Record<string, string | number | string[] | undefined | null>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    for (const v of Array.isArray(value) ? value : [value]) search.append(key, String(v));
  }
  const text = search.toString();
  return text ? `?${text}` : "";
}

export const useMe = () => useQuery({ queryKey: ["me"], queryFn: () => api<User>("/api/auth/me"), retry: false });

export const useDashboard = () =>
  useQuery({ queryKey: ["dashboard"], queryFn: () => api<DashboardSummary>("/api/dashboard/summary") });

export const useRepositories = (page = 1) =>
  useQuery({
    queryKey: ["repositories", page],
    queryFn: () => api<Page<Repository>>(`/api/repositories${qs({ page, page_size: 50 })}`),
    placeholderData: keepPreviousData,
  });

export const useRepository = (id: number) =>
  useQuery({ queryKey: ["repository", id], queryFn: () => api<Repository>(`/api/repositories/${id}`) });

export const useRepositoryScans = (id: number, page = 1) =>
  useQuery({
    queryKey: ["repository-scans", id, page],
    queryFn: () => api<Page<Scan>>(`/api/repositories/${id}/scans${qs({ page, page_size: 20 })}`),
    placeholderData: keepPreviousData,
  });

export const usePolicySummary = (id: number) =>
  useQuery({ queryKey: ["policy-summary", id], queryFn: () => api<PolicySummary>(`/api/repositories/${id}/policy/summary`) });

export const usePolicy = (id: number, enabled = true) =>
  useQuery({ queryKey: ["policy", id], queryFn: () => api<PolicyOut>(`/api/repositories/${id}/policy`), enabled });

export const usePolicyVersions = (id: number, enabled = true) =>
  useQuery({
    queryKey: ["policy-versions", id],
    queryFn: () => api<PolicyVersion[]>(`/api/repositories/${id}/policy/versions`),
    enabled,
  });

export const useScan = (id: number) =>
  useQuery({ queryKey: ["scan", id], queryFn: () => api<ScanDetail>(`/api/scans/${id}`) });

/** Can be megabytes, so it is only fetched once the panel is opened. A scan's output never changes. */
export const useRawOutput = (scanId: number, enabled: boolean) =>
  useQuery({
    queryKey: ["raw-output", scanId],
    queryFn: () => api<RawScannerOutput[]>(`/api/scans/${scanId}/raw-output`),
    enabled,
    staleTime: Infinity,
  });

export interface FindingFilters {
  severity: string[];
  tool?: string;
  status?: string;
  file?: string;
  page: number;
}

export const useFindings = (scanId: number, f: FindingFilters) =>
  useQuery({
    queryKey: ["findings", scanId, f],
    queryFn: () =>
      api<Page<Finding>>(`/api/scans/${scanId}/findings${qs({ ...f, page_size: 25 })}`),
    placeholderData: keepPreviousData,
  });

export const useFinding = (id: number | null) =>
  useQuery({
    queryKey: ["finding", id],
    queryFn: () => api<FindingDetail>(`/api/findings/${id}`),
    enabled: id !== null,
  });

export const useExceptions = (state?: ExceptionState, page = 1) =>
  useQuery({
    queryKey: ["exceptions", state, page],
    queryFn: () => api<Page<PolicyException>>(`/api/exceptions${qs({ state, page, page_size: 25 })}`),
    placeholderData: keepPreviousData,
  });

export interface AuditFilters {
  event_type?: string;
  object_type?: string;
  page: number;
}

export const useAudit = (f: AuditFilters, enabled = true) =>
  useQuery({
    queryKey: ["audit", f],
    queryFn: () => api<Page<AuditEvent>>(`/api/audit-events${qs({ ...f, page_size: 30 })}`),
    placeholderData: keepPreviousData,
    enabled,
  });

export const useSystemStatus = () =>
  useQuery({ queryKey: ["system"], queryFn: () => api<SystemStatus>("/api/system/status") });

export const useUsers = (enabled: boolean) =>
  useQuery({ queryKey: ["users"], queryFn: () => api<Page<User>>("/api/users?page_size=200"), enabled });

export const useDecision = (scanId: number) =>
  useQuery({ queryKey: ["decision", scanId], queryFn: () => api<Decision>(`/api/scans/${scanId}/decision`) });

// --- mutations ------------------------------------------------------------------

export function useInvalidate() {
  const client = useQueryClient();
  return (...keys: string[]) => Promise.all(keys.map((key) => client.invalidateQueries({ queryKey: [key] })));
}

export function useExceptionAction() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({ id, action }: { id: number; action: "approve" | "reject" | "revoke" }) =>
      api<PolicyException>(`/api/exceptions/${id}/${action}`, { method: "POST" }),
    onSuccess: () => invalidate("exceptions", "finding", "audit"),
  });
}

export function useRequestException() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({ findingId, reason, expiresAt }: { findingId: number; reason: string; expiresAt: string }) =>
      api<PolicyException>(`/api/findings/${findingId}/exceptions`, {
        method: "POST",
        body: { reason, expires_at: expiresAt },
      }),
    onSuccess: () => invalidate("exceptions", "finding", "audit"),
  });
}

export function useSavePolicy(repoId: number) {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: (yaml: string) => api<PolicyOut>(`/api/repositories/${repoId}/policy`, { method: "PUT", yaml }),
    onSuccess: () => invalidate("policy", "policy-versions", "policy-summary", "audit"),
  });
}

export const validatePolicy = (yaml: string) =>
  api<PolicyValidation>("/api/policies/validate", { method: "POST", yaml });

export function useRotateToken() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: (repoId: number) =>
      api<{ repository_id: number; token: string }>(`/api/repositories/${repoId}/ci-token`, { method: "POST" }),
    onSuccess: () => invalidate("repositories", "audit"),
  });
}

export function useUpdateRetention() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({ repoId, days }: { repoId: number; days: number | null }) =>
      api<Repository>(`/api/repositories/${repoId}/settings`, { method: "PATCH", body: { retention_days: days } }),
    onSuccess: () => invalidate("repositories", "repository", "audit"),
  });
}

export function useRunRetention() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: () =>
      api<{ scans_deleted: number; findings_deleted: number }>("/api/system/retention/run", { method: "POST" }),
    onSuccess: () => invalidate("dashboard", "repositories", "repository-scans", "audit"),
  });
}

export function useChangeRole() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({ userId, role }: { userId: number; role: Role }) =>
      api<User>(`/api/users/${userId}/role`, { method: "PATCH", body: { role } }),
    onSuccess: () => invalidate("users", "audit"),
  });
}
