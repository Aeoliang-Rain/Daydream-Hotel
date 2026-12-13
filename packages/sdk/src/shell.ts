import type { MemberSummary, UploadedFileDto } from "@daydream/contracts";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { apiFetch, maxUploadBytes, resolveApiUrl } from "./client.js";
import { toast } from "./notifications.js";
export function useHostMembers() {
  const query = useQuery({
    queryKey: ["daydream", "members"],
    queryFn: async () => {
      const list = await apiFetch<MemberSummary[]>("/api/v1/members");
      return list.map((m) => ({
        ...m,
        avatarUrl: m.avatarUrl ? resolveApiUrl(m.avatarUrl) : null,
      }));
    },
  });

  return {
    members: query.data ?? [],
    isLoading: query.isLoading,
    error: query.error,
    refetch: query.refetch,
  };
}

export function useHostShellFileUpload() {
  const [isUploading, setIsUploading] = useState(false);

  async function upload(file: File): Promise<UploadedFileDto> {
    setIsUploading(true);
    try {
      const form = new FormData();
      if (file.size > maxUploadBytes()) throw new Error("文件超出上传限制");
      form.append("file", file);
      form.append("appSlug", "shell");
      const uploaded = await apiFetch<UploadedFileDto>("/api/v1/files/upload", {
        headers: { "X-Daydream-Caller-Scope": "shell" },
        method: "POST",
        body: form,
      });
      return {
        ...uploaded,
        url: resolveApiUrl(uploaded.url),
      };
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "上传文件失败");
      throw err;
    } finally {
      setIsUploading(false);
    }
  }

  return { upload, isUploading };
}
