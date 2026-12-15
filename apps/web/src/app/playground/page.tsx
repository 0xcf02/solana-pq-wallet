import Playground from '@/components/Playground';

export const metadata = { title: 'PQ Wallet (Devnet): Solana PQ Wallet' };

export default function Page() {
  return (
    <div className="pt-8">
      <Playground />
      <p className="mt-10 text-center text-xs text-mute">Devnet only. Keys stay in this browser&apos;s localStorage.</p>
    </div>
  );
}
