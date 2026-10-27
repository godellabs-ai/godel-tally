"use client";
import { ConnectorsHub } from "@/components/connectors-hub";
import { PageData } from "@/components/page-data";
import { getTallyConnectors } from "@/lib/tally";
export default function ConnectorsPage() {
  return <PageData load={getTallyConnectors}>{data => <ConnectorsHub initialData={data} />}</PageData>;
}
