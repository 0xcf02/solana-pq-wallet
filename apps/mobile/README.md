# Solana PQ Wallet: mobile (Expo)

React Native app for iOS and Android built on the shared `@0xcf02/solana-pq` SDK.

```bash
# from the repository root
npm install && npm run build:sdk
cd apps/mobile && npm install        # installs the SDK as a real copy (.npmrc install-links=true)
npx expo start                       # open in Expo Go
npm run build                        # typecheck + Metro export for Android and iOS (Hermes bytecode)
npx eas-cli build -p android --profile preview   # installable APK
```

- The master seed and the Ed25519 gas burner are stored with `expo-secure-store`
  (`WHEN_UNLOCKED_THIS_DEVICE_ONLY`).
- Polyfills (`react-native-get-random-values`, the URL polyfill and `Buffer`) are loaded in `index.ts` before the
  SDK.
- The app is not part of the npm workspaces, so its React Native / React versions stay independent of the
  Next.js app.
