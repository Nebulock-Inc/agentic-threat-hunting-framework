import { readFileSync } from 'fs';
import { join } from 'path';
import { getScriptDir } from './utils.ts';

export interface Config {
  repo: string;
  repoPath: string;
  intervalMinutes: number;
  triggerLabel: string;
  /** @deprecated Ignored. The write-permission author gate is always on. */
  requireCollaborator?: boolean;
  readinessCriteria: string[];
  draftCommentTemplate: string;
  /** Docker image for the sandboxed worker (default athf-automation-worker:local). */
  workerImage?: string;
  /** Internal Docker network the worker joins (default athf-worker-net). */
  workerNetwork?: string;
  /** Paths the worker may not change; a trailing '/' means a directory prefix. */
  protectedPaths?: string[];
  /** Upper bound on commits accepted from one worker run (default 20). */
  maxCommits?: number;
}

const __dir = getScriptDir(import.meta.url);

export function loadConfig(): Config {
  const configPath = join(__dir, 'config.json');
  let raw: string;
  try {
    raw = readFileSync(configPath, 'utf-8');
  } catch {
    console.error(`Config not found at: ${configPath}`);
    console.error('Copy automation/config.example.json → automation/config.json and fill in repoPath.');
    process.exit(1);
  }
  const parsed = JSON.parse(raw);
  delete parsed._comment;
  if (parsed.requireCollaborator === false) {
    console.warn('config.requireCollaborator=false is ignored: the write-permission author gate cannot be disabled.');
  }
  return parsed as Config;
}
