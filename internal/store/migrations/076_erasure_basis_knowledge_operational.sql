-- TASK-143: inverse native capture predicates; no new authority or projection.
CREATE INDEX erasure_basis_knowledge_sweep_origin
 ON knowledge_lineage_sweep_commands(origin_id,origin_revision,principal,command_id);
CREATE INDEX erasure_basis_knowledge_sweep_version
 ON knowledge_lineage_sweep_participants(knowledge_id,revision,principal,command_id);
CREATE INDEX erasure_basis_knowledge_frontier_node
 ON knowledge_lineage_frontier(node_id,origin_id,origin_revision);
