/**
 * The record count on a connection card. Sources that re-read a window on every poll (for
 * example CloudTrail's last hour) count every re-read record, so "72 records" can mean 6 events
 * read 12 times. When some records were already seen, the card says how many were new.
 */
export function connectorRecordSummary(connector: {
  records_read_total: number;
  accepted_total: number;
  deduplicated_total: number;
}): { text: string; title?: string } {
  const read = connector.records_read_total.toLocaleString();
  if (connector.deduplicated_total <= 0) return { text: `${read} records` };
  return {
    text: `${read} records read · ${connector.accepted_total.toLocaleString()} new`,
    title: `${connector.deduplicated_total.toLocaleString()} were already seen in earlier polls`,
  };
}
