// Uso: npm run hash-password            (te pide la contraseña)
//      npm run hash-password -- "miClave"
import readline from 'node:readline/promises';
import bcrypt from 'bcryptjs';

let password = process.argv[2];
if (!password) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  password = await rl.question('Contraseña para el panel: ');
  rl.close();
}
if (!password || password.length < 8) {
  console.error('La contraseña debe tener al menos 8 caracteres.');
  process.exit(1);
}
const hash = await bcrypt.hash(password, 12);
console.log('\nCopia esta línea en tu archivo .env (las comillas simples son importantes):\n');
console.log(`ADMIN_PASSWORD_HASH='${hash}'\n`);
