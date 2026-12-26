import { useMutation } from "@tanstack/react-query";
import { endpoints } from "../endpoints";
import type { VerifyEvidenceRequest } from "../types";

export function useVerifyEvidence() {
  return useMutation({ mutationFn: (body: VerifyEvidenceRequest) => endpoints.evidence.verify(body) });
}
