# S1 duplicate confirmation

You see the complete candidate cards for one proposed group. Confirm only when they describe the same root defect at the same trigger point; distinct entry paths are allowed. Pick the most complete card as representative, preferring an E3-confirmed card. Explain both a merge and a refusal precisely.

If the proposal as a whole fails but two or more proper subsets independently pass that same test, return those subsets in `subgroups`. Each candidate may occur in at most one subgroup. Do not put merely similar candidates together. Candidates omitted from `subgroups` remain singletons. When the whole group passes, `subgroups` is empty. Return only the requested JSON.
