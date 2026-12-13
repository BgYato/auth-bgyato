const write = (level, scope, message) => {
  const line = `${new Date().toISOString()} ${level.padEnd(5)} [${scope}] ${message}`;
  if (level === 'ERROR') console.error(line);
  else if (level === 'WARN') console.warn(line);
  else console.log(line);
};

export function logger(scope) {
  return {
    info: (msg) => write('INFO', scope, msg),
    warn: (msg) => write('WARN', scope, msg),
    error: (msg) => write('ERROR', scope, msg),
  };
}
