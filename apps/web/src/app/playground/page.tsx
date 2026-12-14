import Playground from '@/components/Playground';

export const metadata = { title: 'Devnet playground: Solana PQ Wallet' };

export default function Page() {
  return (
    <div className="pt-10">
      <h1 className="text-3xl font-bold">Devnet playground</h1>
      <p className="mt-2 max-w-3xl text-sm text-mute">
        Derive a Merkle-Winternitz key tree in your browser, create a persistent PQ wallet on Solana Devnet, fund it,
        and move SOL and SPL tokens with post-quantum signatures. Each transaction shows its exact byte size and
        compute units, and you can replay a spent signature to watch the program reject it. Keys stay in this
        browser&apos;s localStorage. Devnet only.
      </p>
      <Playground />
    </div>
  );
}
