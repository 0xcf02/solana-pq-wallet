/**
 * Solana PQ Wallet mobile app. Same SDK as the web hub and the extension:
 * the master seed and the Ed25519 gas burner live in the OS keychain
 * (expo-secure-store); every outgoing action is a Merkle-Winternitz
 * signature verified on chain.
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ActivityIndicator,
  Linking,
  Pressable,
  RefreshControl,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';
import { SafeAreaProvider, SafeAreaView } from 'react-native-safe-area-context';
import { StatusBar } from 'expo-status-bar';
import * as SecureStore from 'expo-secure-store';
import * as Clipboard from 'expo-clipboard';
import { LAMPORTS_PER_SOL, PublicKey } from '@solana/web3.js';
import {
  createConnection,
  explorerAddressUrl,
  fromHex,
  isLeafSpent,
  LEAVES,
  loadOrCreateBurner,
  PqWallet,
  PqWalletClient,
  randomBytes,
  ROTATION_FALLBACK_LEAVES,
  ROTATION_LEAF,
  StorageLeafTracker,
  toHex,
  TX_PACKET_LIMIT,
  type KeyValueStore,
  type SendResult,
  type WalletState,
} from '@0xcf02/solana-pq';

const RPC = 'https://api.devnet.solana.com';
const SEED_KEY = 'pqw.seed';

// SecureStore keys may only contain [A-Za-z0-9._-]: map SDK keys onto that alphabet.
const secureStore: KeyValueStore = {
  getItem: (k) => SecureStore.getItemAsync(k.replace(/[^A-Za-z0-9._-]/g, '_')),
  setItem: (k, v) => SecureStore.setItemAsync(k.replace(/[^A-Za-z0-9._-]/g, '_'), v),
};

/** Leaves open to regular actions: 0..60 (61 and 62 are rotation fallbacks, 63 is the rotation leaf). */
const REGULAR_LEAVES = ROTATION_LEAF - ROTATION_FALLBACK_LEAVES;
const short = (a: string) => `${a.slice(0, 4)}...${a.slice(-4)}`;

const C = { ink: '#07090d', panel: '#0e131b', edge: '#1c2533', mute: '#8a97ab', pq: '#5eead4', bad: '#f87171', rot: '#a78bfa', warn: '#fbbf24' };

function Button({ title, onPress, kind = 'ghost', disabled }: { title: string; onPress: () => void; kind?: 'primary' | 'ghost' | 'rot'; disabled?: boolean }) {
  return (
    <Pressable
      onPress={onPress}
      disabled={disabled}
      style={[s.btn, kind === 'primary' && s.btnPrimary, kind === 'rot' && { borderColor: C.rot }, disabled && { opacity: 0.4 }]}
    >
      <Text style={[s.btnText, kind === 'primary' && { color: C.ink }, kind === 'rot' && { color: C.rot }]}>{title}</Text>
    </Pressable>
  );
}

/** Shortened address with copy and Explorer buttons. */
function Address({ address, large }: { address: string; large?: boolean }) {
  const [copied, setCopied] = useState(false);
  return (
    <View style={s.row}>
      <Text style={[s.mono, large && { fontSize: 15 }]}>{short(address)}</Text>
      <Pressable
        style={s.chip}
        onPress={() =>
          void Clipboard.setStringAsync(address).then(() => {
            setCopied(true);
            setTimeout(() => setCopied(false), 1200);
          })
        }
      >
        <Text style={s.chipText}>{copied ? 'Copied' : 'Copy'}</Text>
      </Pressable>
      <Pressable style={s.chip} onPress={() => void Linking.openURL(explorerAddressUrl(address))}>
        <Text style={s.chipText}>Explorer ↗</Text>
      </Pressable>
    </View>
  );
}

export default function App() {
  const connection = useMemo(() => createConnection(RPC), []);
  const tracker = useMemo(() => new StorageLeafTracker(secureStore, 'pqw.leaves.'), []);
  const [seedHex, setSeedHex] = useState<string | null | undefined>(undefined);
  const [client, setClient] = useState<PqWalletClient | null>(null);
  const [state, setState] = useState<WalletState | null>(null);
  const [balances, setBalances] = useState({ wallet: 0, burner: 0 });
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [last, setLast] = useState<SendResult | null>(null);
  const [importHex, setImportHex] = useState('');
  const [to, setTo] = useState('');
  const [amount, setAmount] = useState('0.01');
  const [showKeys, setShowKeys] = useState(false);
  const [showImport, setShowImport] = useState(false);

  useEffect(() => {
    void SecureStore.getItemAsync(SEED_KEY).then((v) => setSeedHex(v));
  }, []);

  useEffect(() => {
    if (!seedHex) return;
    void (async () => {
      const wallet = PqWallet.fromMasterSeed(fromHex(seedHex));
      const burner = await loadOrCreateBurner(secureStore);
      setClient(new PqWalletClient(connection, wallet, burner, { tracker, cluster: 'devnet' }));
    })();
  }, [seedHex, connection, tracker]);

  const refresh = useCallback(async () => {
    if (!client) return;
    try {
      const [st, w, b] = await Promise.all([
        client.fetchState(),
        connection.getBalance(client.wallet.address),
        connection.getBalance(client.feePayer.publicKey),
      ]);
      setState(st);
      setBalances({ wallet: w / LAMPORTS_PER_SOL, burner: b / LAMPORTS_PER_SOL });
    } catch (e) {
      setMessage(String(e));
    }
  }, [client, connection]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const run = async (label: string, fn: () => Promise<SendResult | void>) => {
    setBusy(label);
    setMessage(null);
    try {
      const r = await fn();
      if (r) setLast(r);
      setMessage(`${label}: done`);
    } catch (e) {
      setMessage(`${label}: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(null);
      void refresh();
    }
  };

  const saveSeed = async (hex: string) => {
    await SecureStore.setItemAsync(SEED_KEY, hex, { keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY });
    setSeedHex(hex);
  };

  const keysLeft = state
    ? Array.from({ length: REGULAR_LEAVES }, (_, i) => i).filter((i) => !isLeafSpent(state.spent, i)).length
    : REGULAR_LEAVES;

  if (seedHex === undefined) {
    return <View style={[s.root, { justifyContent: 'center' }]}><ActivityIndicator color={C.pq} /></View>;
  }

  return (
    <SafeAreaProvider>
      <SafeAreaView style={s.root}>
        <StatusBar style="light" />
        <ScrollView contentContainerStyle={s.scroll} refreshControl={<RefreshControl refreshing={false} onRefresh={refresh} tintColor={C.pq} />}>
          <View style={s.header}>
            <View style={s.logo}><Text style={s.logoText}>PQ</Text></View>
            <View>
              <Text style={s.title}>Solana PQ Wallet</Text>
              <Text style={s.mute}>Merkle-Winternitz | Devnet</Text>
            </View>
          </View>

          {!seedHex ? (
            <View style={s.card}>
              <Text style={s.h2}>Create a post-quantum wallet</Text>
              <Text style={s.mute}>Hash-based one-time keys. One address, forever.</Text>
              <Button kind="primary" title="Create wallet" onPress={() => void saveSeed(toHex(randomBytes(32)))} />
              <Pressable onPress={() => setShowImport((v) => !v)} style={{ alignSelf: 'center', padding: 4 }}>
                <Text style={s.mute}>{showImport ? 'Cancel import' : 'Import seed'}</Text>
              </Pressable>
              {showImport && (
                <>
                  <TextInput style={s.input} placeholder="64-hex master seed" placeholderTextColor={C.mute} value={importHex} onChangeText={setImportHex} autoCapitalize="none" />
                  <Button
                    title="Import"
                    disabled={!/^[0-9a-fA-F]{64}$/.test(importHex.trim())}
                    onPress={() => void saveSeed(importHex.trim().toLowerCase())}
                  />
                </>
              )}
            </View>
          ) : !client ? (
            <View style={s.card}><ActivityIndicator color={C.pq} /><Text style={s.mute}>Deriving 64 one-time keys...</Text></View>
          ) : (
            <>
              <View style={s.card}>
                <Address address={client.wallet.address.toBase58()} large />
                <Text style={s.big}>{balances.wallet.toFixed(4)} SOL</Text>
                {state ? (
                  <>
                    <View style={[s.row, { justifyContent: 'space-between' }]}>
                      <Text style={s.mute}>Epoch {state.epoch} · {state.actions.toString()} PQ actions</Text>
                      <Pressable onPress={() => setShowKeys((v) => !v)} hitSlop={8}>
                        <Text style={[s.mono, { color: keysLeft / REGULAR_LEAVES < 0.15 ? C.warn : '#e6edf6' }]}>
                          {keysLeft} / {REGULAR_LEAVES} keys left {showKeys ? '▴' : '▾'}
                        </Text>
                      </Pressable>
                    </View>
                    <View style={s.bar}>
                      <View
                        style={[
                          s.barFill,
                          { width: `${(keysLeft / REGULAR_LEAVES) * 100}%` },
                          keysLeft / REGULAR_LEAVES < 0.15 && { backgroundColor: C.warn },
                        ]}
                      />
                    </View>
                    {showKeys && (
                      <>
                        <View style={s.grid}>
                          {Array.from({ length: LEAVES }, (_, i) => (
                            <View
                              key={i}
                              style={[
                                s.cell,
                                isLeafSpent(state.spent, i) && { backgroundColor: C.bad, borderColor: C.bad },
                                i >= REGULAR_LEAVES && !isLeafSpent(state.spent, i) && { borderColor: C.rot },
                              ]}
                            />
                          ))}
                        </View>
                        <Text style={s.mute}>Red: spent · purple: {REGULAR_LEAVES}–63 reserved for rotation</Text>
                      </>
                    )}
                  </>
                ) : (
                  <Button kind="primary" title="Initialize wallet on Devnet" disabled={!!busy} onPress={() => void run('Initialize', () => client.initialize())} />
                )}
              </View>

              <View style={s.card}>
                <View style={[s.row, { justifyContent: 'space-between' }]}>
                  <Text style={s.label}>Gas burner (fees only)</Text>
                  <Text style={s.mono}>{balances.burner.toFixed(4)} SOL</Text>
                </View>
                <Address address={client.feePayer.publicKey.toBase58()} />
                <Pressable onPress={() => void Linking.openURL('https://faucet.solana.com')}>
                  <Text style={s.link}>Fund it at faucet.solana.com ↗</Text>
                </Pressable>
              </View>

              <View style={s.card}>
                <Text style={s.h2}>Send SOL with a PQ signature</Text>
                <TextInput style={s.input} placeholder="Recipient address" placeholderTextColor={C.mute} value={to} onChangeText={setTo} autoCapitalize="none" />
                <TextInput style={s.input} keyboardType="decimal-pad" value={amount} onChangeText={setAmount} />
                <Button
                  kind="primary"
                  title="Sign (WOTS+) and send"
                  disabled={!!busy || !state}
                  onPress={() =>
                    void run('PQ transfer', () =>
                      client.transferSol(new PublicKey(to.trim()), BigInt(Math.round(parseFloat(amount) * LAMPORTS_PER_SOL))),
                    )
                  }
                />
                <Button kind="rot" title="rotate_root (new tree, same address)" disabled={!!busy || !state} onPress={() => void run('rotate_root', () => client.rotateRoot())} />
              </View>

              {last && (
                <View style={s.card}>
                  <Text style={s.label}>Last transaction</Text>
                  <Text style={s.mono}>
                    {last.txBytes} / {TX_PACKET_LIMIT} bytes | {last.computeUnits?.toLocaleString() ?? '?'} CU
                    {last.action ? ` | leaf ${last.action.leaf}` : ''}
                  </Text>
                  <Pressable onPress={() => void Linking.openURL(last.explorerUrl)}>
                    <Text style={s.link}>{last.signature.slice(0, 24)}...</Text>
                  </Pressable>
                </View>
              )}
            </>
          )}

          {busy && <View style={s.row}><ActivityIndicator color={C.pq} /><Text style={s.mute}>{busy}...</Text></View>}
          {message && <Text style={[s.mute, { color: message.includes('done') ? C.pq : C.bad }]}>{message}</Text>}
        </ScrollView>
      </SafeAreaView>
    </SafeAreaProvider>
  );
}

const s = StyleSheet.create({
  root: { flex: 1, backgroundColor: C.ink },
  scroll: { padding: 16, gap: 14 },
  header: { flexDirection: 'row', alignItems: 'center', gap: 10, marginBottom: 4 },
  logo: { width: 36, height: 36, borderRadius: 9, backgroundColor: C.pq, alignItems: 'center', justifyContent: 'center' },
  logoText: { color: C.ink, fontWeight: '900' },
  title: { color: '#e6edf6', fontSize: 17, fontWeight: '600' },
  h2: { color: '#e6edf6', fontSize: 15, fontWeight: '600' },
  mute: { color: C.mute, fontSize: 12 },
  label: { color: C.mute, fontSize: 10, letterSpacing: 1, textTransform: 'uppercase' },
  mono: { color: '#e6edf6', fontFamily: 'monospace', fontSize: 12 },
  big: { color: C.pq, fontSize: 26, fontWeight: '600' },
  link: { color: C.pq, fontSize: 12, textDecorationLine: 'underline' },
  card: { backgroundColor: C.panel, borderColor: C.edge, borderWidth: 1, borderRadius: 14, padding: 14, gap: 8 },
  input: { borderColor: C.edge, borderWidth: 1, borderRadius: 8, padding: 10, color: '#e6edf6', fontFamily: 'monospace' },
  btn: { borderColor: C.edge, borderWidth: 1, borderRadius: 8, paddingVertical: 10, paddingHorizontal: 14, alignItems: 'center' },
  btnPrimary: { backgroundColor: C.pq, borderColor: C.pq },
  btnText: { color: '#e6edf6', fontWeight: '600' },
  row: { flexDirection: 'row', gap: 8, alignItems: 'center' },
  grid: { flexDirection: 'row', flexWrap: 'wrap', gap: 3, marginTop: 6 },
  cell: { width: 16, height: 16, borderRadius: 3, borderWidth: 1, borderColor: C.edge },
  bar: { height: 5, borderRadius: 3, backgroundColor: C.ink, overflow: 'hidden' },
  barFill: { height: 5, borderRadius: 3, backgroundColor: C.pq },
  chip: { borderColor: C.edge, borderWidth: 1, borderRadius: 6, paddingVertical: 3, paddingHorizontal: 8 },
  chipText: { color: C.mute, fontSize: 11 },
});
