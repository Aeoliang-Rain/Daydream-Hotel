import pg from "pg";

export interface PgPoolFactoryOptions {
  max?: number;
  connectionTimeoutMillis?: number;
  idleTimeoutMillis?: number;
  statementTimeoutMs?: number;
  idleInTransactionTimeoutMs?: number;
  keepAlive?: boolean;
  label?: string;
  onError?: (err: Error) => void;
}

export interface PgClientFactoryOptions {
  connectionTimeoutMillis?: number;
  statementTimeoutMs?: number;
  keepAlive?: boolean;
  label?: string;
}

const DEFAULT_CONNECTION_TIMEOUT_MS = 5000;
const DEFAULT_IDLE_TIMEOUT_MS = 30000;
const DEFAULT_STATEMENT_TIMEOUT_MS = 30000;
const DEFAULT_IDLE_IN_TX_TIMEOUT_MS = 30000;

export function createPgPool(
  connectionString: string,
  options: PgPoolFactoryOptions = {},
): pg.Pool {
  const label = options.label ?? "default";
  const pool = new pg.Pool({
    connectionString,
    max: options.max ?? 16,
    connectionTimeoutMillis: options.connectionTimeoutMillis ?? DEFAULT_CONNECTION_TIMEOUT_MS,
    idleTimeoutMillis: options.idleTimeoutMillis ?? DEFAULT_IDLE_TIMEOUT_MS,
    keepAlive: options.keepAlive ?? true,
    statement_timeout:
      options.statementTimeoutMs === 0
        ? false
        : (options.statementTimeoutMs ?? DEFAULT_STATEMENT_TIMEOUT_MS),
    idle_in_transaction_session_timeout:
      options.idleInTransactionTimeoutMs ?? DEFAULT_IDLE_IN_TX_TIMEOUT_MS,
  });
  pool.on("error", (err) => {
    if (options.onError) {
      options.onError(err);
      return;
    }
    const code = (err as NodeJS.ErrnoException & { code?: string })?.code ?? "unknown";
    console.error(`[pg-pool:${label}] idle client error (${code})`);
  });
  return pool;
}

export function createPgClient(
  connectionString: string,
  options: PgClientFactoryOptions = {},
): pg.Client {
  return new pg.Client({
    connectionString,
    connectionTimeoutMillis: options.connectionTimeoutMillis ?? DEFAULT_CONNECTION_TIMEOUT_MS,
    keepAlive: options.keepAlive ?? true,
    ...(options.statementTimeoutMs !== undefined
      ? { statement_timeout: options.statementTimeoutMs === 0 ? false : options.statementTimeoutMs }
      : {}),
  });
}
