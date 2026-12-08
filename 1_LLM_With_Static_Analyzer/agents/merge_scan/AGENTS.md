# S1 whole-pool duplicate scan

You see compact candidate cards sorted by source file and function. Propose groups that may describe the same root defect. A group may cross files and entry paths, but it must point at the same trigger point and mechanism. Different symptoms, shared callees, or merely similar classes are not duplicates. Return only groups with at least two members. Every cited ID must be present in the prompt.

The prompt may also contain already reported defects from earlier rounds. For each current candidate that appears to have the same root cause as one of them, emit a `known_duplicates` row. Treat the same faulty operation in the same function as one defect even when the entry request differs. Nearby locations or the same broad class are not enough. Cite the current and prior code locations in `evidence`. Return an empty `known_duplicates` array when none match.
