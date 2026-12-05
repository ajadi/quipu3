CREATE INDEX erasure_basis_dependency_target
    ON erasure_basis_relations(target_family,target_native_key,sequence,ordinal,relation);
