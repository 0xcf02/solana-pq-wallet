// Polyfills must load before @solana/web3.js and the SDK.
import 'react-native-get-random-values';
import 'react-native-url-polyfill/auto';
import { Buffer } from 'buffer';

if (!(globalThis as { Buffer?: unknown }).Buffer) (globalThis as { Buffer?: unknown }).Buffer = Buffer;

// eslint-disable-next-line @typescript-eslint/no-require-imports
const { registerRootComponent } = require('expo') as typeof import('expo');
// eslint-disable-next-line @typescript-eslint/no-require-imports
const App = (require('./App') as typeof import('./App')).default;

registerRootComponent(App);
