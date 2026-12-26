import { useCallback } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { confirmWithDevice } from "../deviceConfirm";
import { endpoints } from "../endpoints";
import { qk } from "../keys";
import type { AICheckSettings, AutomationLevel, BudgetLimits, Environment, ModelChoice, NotificationChannel, NotificationEvents, Preferences } from "../types";

export function useModelSettings() {
  return useQuery({ queryKey: qk.settings.models(), queryFn: ({ signal }) => endpoints.settings.models({ signal }) });
}

export function useSaveModels() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: ModelChoice) => endpoints.settings.putModels(body),
    onSuccess: (m) => {
      qc.setQueryData(qk.settings.models(), m);
      void qc.invalidateQueries({ queryKey: qk.status() });
    },
  });
}

/**
 * Store a provider key (Connect a model). A plain call, not a mutation: a mutation keeps its
 * variables in the query cache, and the key must not stay anywhere in the page once sent.
 */
export function useStoreProviderKey() {
  const qc = useQueryClient();
  return useCallback(
    async (provider: string, key: string) => {
      const m = await endpoints.settings.putProviderKey(provider, key);
      qc.setQueryData(qk.settings.models(), m);
      void qc.invalidateQueries({ queryKey: qk.status() });
      return m;
    },
    [qc],
  );
}

export function useTestModel() {
  return useMutation({ mutationFn: (model: string) => endpoints.settings.testModel(model) });
}

export function useBudget() {
  return useQuery({ queryKey: qk.settings.budget(), queryFn: ({ signal }) => endpoints.settings.budget({ signal }) });
}

export function useSaveBudget() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: BudgetLimits) => endpoints.settings.putBudget(body),
    onSuccess: (b) => qc.setQueryData(qk.settings.budget(), b),
  });
}

export function useGuardSettings() {
  return useQuery({ queryKey: qk.settings.guard(), queryFn: ({ signal }) => endpoints.settings.guard({ signal }) });
}
export function useSaveGuardSettings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: AICheckSettings) => endpoints.settings.putGuard(body),
    onSuccess: (g) => qc.setQueryData(qk.settings.guard(), g),
  });
}

export function useAutomation() {
  return useQuery({ queryKey: qk.settings.automation(), queryFn: ({ signal }) => endpoints.settings.automation({ signal }) });
}

export function useSetAutomationLevel() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ environment, level }: { environment: Environment; level: AutomationLevel }) => endpoints.settings.putAutomationLevel(environment, level),
    onSuccess: (a) => {
      qc.setQueryData(qk.settings.automation(), a);
      void qc.invalidateQueries({ queryKey: qk.status() });
    },
  });
}

export function useSetAutomationMaximum() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ environment, maxLevel, reason }: { environment: Environment; maxLevel: AutomationLevel; reason?: string }) =>
      confirmWithDevice((approvalId) => endpoints.settings.putAutomationMaximum(environment, maxLevel, reason, approvalId)),
    onSuccess: (a) => {
      qc.setQueryData(qk.settings.automation(), a);
      void qc.invalidateQueries({ queryKey: qk.status() });
    },
  });
}

export function useNotifications() {
  return useQuery({ queryKey: qk.settings.notifications(), queryFn: ({ signal }) => endpoints.settings.notifications({ signal }) });
}

export function useSaveNotifications() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: NotificationEvents) => endpoints.settings.putNotifications(body),
    onSuccess: (n) => qc.setQueryData(qk.settings.notifications(), n),
  });
}

export function useTestNotification() {
  return useMutation({ mutationFn: (channel: NotificationChannel) => endpoints.settings.testNotification(channel) });
}

export function usePreferences() {
  return useQuery({ queryKey: qk.settings.preferences(), queryFn: ({ signal }) => endpoints.settings.preferences({ signal }) });
}

export function useSavePreferences() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: Preferences) => endpoints.settings.putPreferences(body),
    onMutate: async (body) => {
      await qc.cancelQueries({ queryKey: qk.settings.preferences() });
      const prev = qc.getQueryData<Preferences>(qk.settings.preferences());
      qc.setQueryData(qk.settings.preferences(), body);
      return { prev };
    },
    onError: (_e, _b, ctx) => {
      if (ctx?.prev) qc.setQueryData(qk.settings.preferences(), ctx.prev);
    },
    onSuccess: (p) => qc.setQueryData(qk.settings.preferences(), p),
  });
}
