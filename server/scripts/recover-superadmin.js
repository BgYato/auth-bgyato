import readline from 'node:readline/promises';
import { stdin, stdout } from 'node:process';
import { db, transaction } from '../src/db/index.js';
import { audit } from '../src/modules/audit/audit.js';
import { hasTotp, mfaRepo } from '../src/modules/auth/mfa.js';
import { backchannelLogout } from '../src/modules/identity/backchannel.js';
import { hashPassword, passwordSchema, usersRepo } from '../src/modules/users/users.repo.js';

function questionHidden(prompt) {
  if (!stdin.isTTY || typeof stdin.setRawMode !== 'function') {
    throw new Error('Ejecuta este comando en una terminal interactiva (TTY).');
  }

  return new Promise((resolve, reject) => {
    let value = '';
    stdin.setEncoding('utf8');

    const finish = (error) => {
      stdin.off('data', onData);
      stdin.setRawMode(false);
      stdout.write('\n');
      if (error) reject(error);
      else resolve(value);
    };

    const onData = (chunk) => {
      for (const char of chunk) {
        if (char === '\u0003') return finish(new Error('Operación cancelada.'));
        if (char === '\r' || char === '\n') return finish();
        if (char === '\u0008' || char === '\u007f') {
          if (value) {
            value = Array.from(value).slice(0, -1).join('');
            stdout.write('\b \b');
          }
          continue;
        }
        if (char >= ' ') {
          value += char;
          stdout.write('*');
        }
      }
    };

    stdout.write(prompt);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.on('data', onData);
  });
}

async function main() {
  const rl = readline.createInterface({ input: stdin, output: stdout });
  let username;
  try {
    username = (await rl.question('Usuario del superadministrador que vas a recuperar: ')).trim();
  } finally {
    rl.close();
  }

  const user = usersRepo.findByUsername(username);
  if (!user || user.role !== 'superadmin' || !user.active) {
    throw new Error('No encontré una cuenta superadministradora activa con ese usuario.');
  }

  stdout.write(`Cuenta seleccionada: ${user.username} (#${user.id}).\n`);
  const confirmation = await questionHidden('Escribe RECUPERAR para continuar: ');
  if (confirmation !== 'RECUPERAR') throw new Error('Confirmación incorrecta; no se hicieron cambios.');

  const password = await questionHidden('Nueva contraseña: ');
  const repeated = await questionHidden('Repite la nueva contraseña: ');
  if (password !== repeated) throw new Error('Las contraseñas no coinciden.');

  const parsed = passwordSchema.safeParse(password);
  if (!parsed.success) throw new Error(parsed.error.issues[0].message);
  if (password.toLowerCase().includes(user.username.toLowerCase())) {
    throw new Error('La contraseña no puede contener el nombre de usuario.');
  }

  const passwordHash = await hashPassword(password);
  transaction(() => usersRepo.setPassword(user.id, passwordHash, false));
  // Si se perdió también el teléfono, la app autenticadora bloquearía la entrada: se quita.
  const hadTotp = hasTotp(user);
  if (hadTotp) mfaRepo.disable(user.id);
  audit(null, 'user.password_reset', user.username, `Recuperación local del superadministrador${hadTotp ? ' (app autenticadora quitada)' : ''}`);
  await backchannelLogout(user.id, { reason: 'recuperación local de contraseña' });
  stdout.write(`Contraseña restablecida para ${user.username}; sesiones y dispositivos de confianza invalidados.\n`);
  if (hadTotp) stdout.write('También se quitó la app autenticadora: vuelve a activarla desde tu cuenta.\n');
}

main()
  .catch((error) => {
    console.error(`✖ ${error.message}`);
    process.exitCode = 1;
  });
