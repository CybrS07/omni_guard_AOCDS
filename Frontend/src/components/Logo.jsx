/** The Omni Guard mark: a shield around an atom, flanked by code brackets. One flat colour (currentColor), no gradient. Same drawing as public/logo.svg. */
export default function Logo({ size = 36, weight = 2.4 }) {
  return (
    <svg viewBox="0 0 64 64" width={size} height={size} fill="none" stroke="currentColor" strokeWidth={weight} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M32 3 56 11v19c0 15-10 25-24 31C18 55 8 45 8 30V11z"/><ellipse cx="32" cy="31" rx="14" ry="5" transform="rotate(45 32 31)"/><ellipse cx="32" cy="31" rx="14" ry="5" transform="rotate(-45 32 31)"/><circle cx="41.0" cy="41.4" r="1.9" fill="currentColor" stroke="none"/><circle cx="21.6" cy="40.0" r="1.9" fill="currentColor" stroke="none"/><circle cx="32" cy="31" r="3" fill="currentColor" stroke="none"/><path d="M15.5 25.5 11 31l4.5 5.5M48.5 25.5 53 31l-4.5 5.5"/>
    </svg>
  )
}
