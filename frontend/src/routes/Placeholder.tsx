import { Empty } from "../components/ui";

export default function Placeholder({ name }: { name: string }) {
  return (
    <div>
      <h1 className="font-display text-3xl text-paper-100">{name}</h1>
      <Empty>This module arrives in a later milestone.</Empty>
    </div>
  );
}
