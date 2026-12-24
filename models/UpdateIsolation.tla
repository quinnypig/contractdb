------------------------ MODULE UpdateIsolation ------------------------
EXTENDS Naturals, FiniteSets

CONSTANT Actors
VARIABLES exists, phase, succeeded
vars == <<exists, phase, succeeded>>

Init == /\ exists = FALSE
        /\ phase = [a \in Actors |-> "check"]
        /\ succeeded = {}

Check(a) == /\ phase[a] = "check"
            /\ phase' = [phase EXCEPT ![a] = IF exists THEN "refused" ELSE "put"]
            /\ UNCHANGED <<exists, succeeded>>

Put(a) == /\ phase[a] = "put"
          /\ exists' = TRUE
          /\ succeeded' = succeeded \cup {a}
          /\ phase' = [phase EXCEPT ![a] = "done"]

Next == \E a \in Actors : Check(a) \/ Put(a)
Spec == Init /\ [][Next]_vars

TypeOK == /\ exists \in BOOLEAN
          /\ phase \in [Actors -> {"check", "put", "done", "refused"}]
          /\ succeeded \subseteq Actors
OnlyOneCreate == Cardinality(succeeded) <= 1
=============================================================================
