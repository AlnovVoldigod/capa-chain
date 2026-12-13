import { asUser, route } from '@forge/api';

export class PermissionError extends Error {
  readonly code = 'FORBIDDEN' as const;
  constructor(message: string) {
    super(message);
    this.name = 'PermissionError';
  }
}

export interface HttpResponseLike {
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
}

export interface PermissionFetcher {
  requestJira(path: ReturnType<typeof route>): Promise<HttpResponseLike>;
  requestConfluence(path: ReturnType<typeof route>): Promise<HttpResponseLike>;
}

const defaultFetcher: PermissionFetcher = {
  requestJira: (path) => asUser().requestJira(path, { headers: { Accept: 'application/json' } }),
  requestConfluence: (path) => asUser().requestConfluence(path, { headers: { Accept: 'application/json' } }),
};

interface MyPermissionsResponse {
  permissions?: Record<string, { havePermission?: boolean }>;
}

export async function assertCanBrowseIssue(
  issueKey: string,
  fetcher: PermissionFetcher = defaultFetcher,
): Promise<void> {
  const res = await fetcher.requestJira(
    route`/rest/api/3/mypermissions?issueKey=${issueKey}&permissions=BROWSE_PROJECTS`,
  );
  if (!res.ok) {
    throw new PermissionError(`Access denied for Jira issue ${issueKey} (HTTP ${res.status}).`);
  }
  const data = (await res.json()) as MyPermissionsResponse;
  if (data?.permissions?.BROWSE_PROJECTS?.havePermission !== true) {
    throw new PermissionError(`You do not have permission to view Jira issue ${issueKey}.`);
  }
}

export async function assertCanEditIssue(
  issueKey: string,
  fetcher: PermissionFetcher = defaultFetcher,
): Promise<void> {
  const res = await fetcher.requestJira(
    route`/rest/api/3/mypermissions?issueKey=${issueKey}&permissions=BROWSE_PROJECTS,EDIT_ISSUES`,
  );
  if (!res.ok) {
    throw new PermissionError(`Access denied to modify Jira issue ${issueKey} (HTTP ${res.status}).`);
  }
  const data = (await res.json()) as MyPermissionsResponse;
  if (
    data?.permissions?.BROWSE_PROJECTS?.havePermission !== true ||
    data?.permissions?.EDIT_ISSUES?.havePermission !== true
  ) {
    throw new PermissionError(`You require EDIT_ISSUES permission on ${issueKey} to perform this action.`);
  }
}

export async function assertCanReadConfluencePage(
  pageId: string,
  fetcher: PermissionFetcher = defaultFetcher,
): Promise<{ id: string; title: string; spaceId?: string; bodyStorage?: string }> {
  const res = await fetcher.requestConfluence(
    route`/wiki/api/v2/pages/${pageId}?body-format=storage`,
  );
  if (!res.ok) {
    throw new PermissionError(`Access denied for Confluence page ${pageId} (HTTP ${res.status}).`);
  }
  const data = (await res.json()) as {
    id?: string;
    title?: string;
    spaceId?: string;
    body?: { storage?: { value?: string } };
  };
  return {
    id: data.id ?? pageId,
    title: data.title ?? `Page ${pageId}`,
    spaceId: data.spaceId,
    bodyStorage: data.body?.storage?.value ?? '',
  };
}

/** Extracts authenticated Atlassian accountId from Forge context; never trusts user-supplied actor names. */
export function actorFromContext(context: unknown): string {
  const accountId = (context as { accountId?: unknown })?.accountId;
  if (typeof accountId === 'string' && accountId.trim().length > 0) {
    return `account:${accountId.trim().slice(0, 64)}`;
  }
  throw new PermissionError('Missing authenticated Atlassian accountId in request context.');
}
