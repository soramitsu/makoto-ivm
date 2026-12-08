import Lean

namespace StatePathGas

/-- A canonical Name and its converted StatePath have the same compact payload
    and fixed 40-byte header. The nominal schema changes the header type only. -/
def framed (bytes : Nat) : Nat := 40 + (if bytes < 128 then 1 else 2) + bytes

/-- At either side of the length-prefix transition the complete pointer envelope
    fits the host workspace and the actual byte charge fits the funded quote. -/
theorem publication (bytes : Nat) (allowed : 0 < bytes ∧ bytes ≤ 255) :
    framed bytes ≤ 297 ∧ 39 + framed bytes ≤ 349 ∧
    16 + framed bytes + framed bytes ≤ 16 + framed bytes + 310 ∧
    (16 + framed bytes + 310) - (16 + framed bytes + framed bytes) = 310 - framed bytes := by
  unfold framed
  split <;> omega

/-- Every funded reservation settles to exactly the charged bytes on success. -/
theorem settle (balance input output : Nat) (funded : 16 + input + 310 ≤ balance)
    (bounded : output ≤ 310) :
    balance - (16 + input + 310) + (310 - output) = balance - (16 + input + output) := by
  omega

end StatePathGas
