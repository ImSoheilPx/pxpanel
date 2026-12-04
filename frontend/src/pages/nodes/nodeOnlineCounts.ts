import type { NodeRecord } from '@/schemas/node';

/*
 * Node-local vs merged online count (c23e1cb2). The panel merges every
 * node-reported online tree and attributes each client to the node whose GUID
 * hosts it; a node's own report covers its whole subtree (its sub-nodes'
 * clients connect through it but count under their own GUIDs), so the
 * node-local count can legitimately exceed the merged one. Show the larger
 * node-local number only while it is larger — otherwise the merged count is
 * already the truth.
 */

export function showsLocalOnlineCount(node: NodeRecord): boolean {
  const local = node.localOnlineCount;
  return typeof local === 'number' && local > (node.onlineCount ?? 0);
}
