import color from "@/assets/brand/labwarden-horizontal-color.svg"
import reversed from "@/assets/brand/labwarden-horizontal-reversed.svg"
import symbolColor from "@/assets/brand/labwarden-symbol-color.svg"
import symbolReversed from "@/assets/brand/labwarden-symbol-reversed.svg"

// Artwork from docs/brand; the wordmark is never set in a font.
export const Lockup = () => (
  <>
    <img src={color} alt="LabWarden" className="h-auto w-30 shrink-0 xl:w-33 dark:hidden" />
    <img src={reversed} alt="LabWarden" className="hidden h-auto w-30 shrink-0 xl:w-33 dark:block" />
  </>
)
export const BrandSymbol = () => (
  <>
    <img src={symbolColor} alt="LabWarden" className="w-16 dark:hidden" />
    <img src={symbolReversed} alt="LabWarden" className="hidden w-16 dark:block" />
  </>
)
