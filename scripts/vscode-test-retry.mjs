import { spawn } from 'node:child_process';

const maxAttempts = Number(process.env.SENTINEL_E2E_MAX_RETRIES ?? 4);
const retryDelayMs = Number(process.env.SENTINEL_E2E_RETRY_DELAY_MS ?? 4000);

function runCommand(command, args) {
  return new Promise((resolve) => {
    const child = spawn(command, args, {
      shell: true,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: process.env
    });

    let output = '';

    child.stdout.on('data', (chunk) => {
      const text = chunk.toString();
      output += text;
      process.stdout.write(text);
    });

    child.stderr.on('data', (chunk) => {
      const text = chunk.toString();
      output += text;
      process.stderr.write(text);
    });

    child.on('close', (code) => {
      resolve({ code: code ?? 1, output });
    });
  });
}

function isTransientVsCodeRuntimeError(logs) {
  const patterns = [
    'Code is currently being updated',
    'Error mutex already exists',
    'CrossAppIPC',
    'instance-already-active'
  ];
  return patterns.some((p) => logs.includes(p));
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function main() {
  console.log('[sentinel:e2e] pretest...');
  const pretest = await runCommand('npm', ['run', '-s', 'pretest']);
  if (pretest.code !== 0) {
    process.exit(pretest.code);
  }

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    console.log(`[sentinel:e2e] vscode-test attempt ${attempt}/${maxAttempts}`);
    const res = await runCommand('npx', ['vscode-test']);
    if (res.code === 0) {
      console.log('[sentinel:e2e] success');
      process.exit(0);
    }

    if (!isTransientVsCodeRuntimeError(res.output)) {
      console.error('[sentinel:e2e] non-transient failure, stop retrying');
      process.exit(res.code);
    }

    if (attempt < maxAttempts) {
      console.warn(`[sentinel:e2e] transient VS Code runtime issue detected, retry in ${retryDelayMs}ms`);
      await sleep(retryDelayMs);
    } else {
      console.error('[sentinel:e2e] max retries reached');
      process.exit(res.code);
    }
  }
}

main().catch((error) => {
  console.error('[sentinel:e2e] unexpected error:', error);
  process.exit(1);
});

