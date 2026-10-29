interface FlowOrderNode {
  value: number;
  pathIds: ReadonlySet<number>;
}

/** Keep absent values last, then preferred paths, then the original count ordering. */
export function compareFlowNodes<T extends FlowOrderNode>(
  left: T,
  right: T,
  preferredPaths: ReadonlySet<number>,
  isBottom: (node: T) => boolean,
): number {
  const preferred = (node: T) => {
    if (preferredPaths.size === 0) return false;
    for (const id of node.pathIds) if (preferredPaths.has(id)) return true;
    return false;
  };
  return Number(isBottom(left)) - Number(isBottom(right))
    || Number(preferred(right)) - Number(preferred(left))
    || right.value - left.value;
}
