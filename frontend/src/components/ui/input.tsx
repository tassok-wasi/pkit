import * as React from "react"
import { Input as InputPrimitive } from "@base-ui/react/input"
import { ChevronDown, ChevronUp } from "lucide-react"
import { cn } from "cn"

const inputBase =
  "h-8 w-full min-w-0 rounded-none border border-input bg-transparent px-2.5 py-1 text-xs transition-colors outline-none file:inline-flex file:h-6 file:border-0 file:bg-transparent file:text-xs file:font-medium file:text-foreground placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-1 focus-visible:ring-ring/50 disabled:pointer-events-none disabled:cursor-not-allowed disabled:bg-input/50 disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-1 aria-invalid:ring-destructive/20 md:text-xs dark:bg-input/30 dark:disabled:bg-input/80 dark:aria-invalid:border-destructive/50 dark:aria-invalid:ring-destructive/40"

const numberInputBase =
  inputBase +
  " pr-8 tabular-nums [appearance:textfield] [&::-webkit-inner-spin-button]:appearance-none [&::-webkit-outer-spin-button]:appearance-none"

type InputProps = React.ComponentProps<"input"> & {
  onStep?: (value: string) => void
}

function Input(props: InputProps) {
  if (props.type === "number") {
    return <NumberInput {...props} />
  }
  const { onStep: _onStep, ...rest } = props
  return <TextInput {...rest} />
}

function TextInput({ className, type, ...props }: React.ComponentProps<"input">) {
  return (
    <InputPrimitive
      type={type}
      data-slot="input"
      className={cn(inputBase, className)}
      {...props}
    />
  )
}

function NumberInput({
  className,
  value,
  min,
  max,
  step,
  disabled,
  readOnly,
  onChange,
  onStep,
  ...props
}: React.ComponentProps<"input"> & {
  onStep?: (value: string) => void
}) {
  const ref = React.useRef<HTMLInputElement>(null)

  const stepValue = toNumber(step) ?? 1
  const minValue = toNumber(min)
  const maxValue = toNumber(max)
  const current = toNumber(value !== undefined ? value : ref.current?.value)

  const apply = (next: number) => {
    const input = ref.current
    if (!input) return
    const clamped = Math.min(
      maxValue ?? Number.POSITIVE_INFINITY,
      Math.max(minValue ?? Number.NEGATIVE_INFINITY, next),
    )
    const text = String(Number(clamped.toFixed(10)))
    const setter = Object.getOwnPropertyDescriptor(
      window.HTMLInputElement.prototype,
      "value",
    )?.set
    setter?.call(input, text)
    onChange?.({ target: input, currentTarget: input } as React.ChangeEvent<HTMLInputElement>)
    onStep?.(text)
  }

  const handleStep = (direction: 1 | -1) => {
    const live = toNumber(ref.current?.value ?? value)
    const base = live ?? minValue ?? 0
    const next = live === null ? base : base + direction * stepValue
    apply(next)
  }

  const atMin = current !== null && minValue !== null && current <= minValue
  const atMax = current !== null && maxValue !== null && current >= maxValue
  const canDecrement = !disabled && !readOnly && !atMin
  const canIncrement = !disabled && !readOnly && !atMax

  return (
    <span className="relative block w-full">
      <InputPrimitive
        ref={ref}
        type="number"
        data-slot="input"
        className={cn(numberInputBase, className)}
        value={value}
        min={min}
        max={max}
        step={step}
        disabled={disabled}
        readOnly={readOnly}
        onChange={onChange}
        {...props}
      />
      <span className="absolute inset-y-px right-px flex w-6 flex-col overflow-hidden border-l border-input">
        <button
          type="button"
          tabIndex={-1}
          aria-label="Increment"
          disabled={!canIncrement || atMax}
          onMouseDown={(event) => event.preventDefault()}
          onClick={() => handleStep(1)}
          className="flex flex-1 items-center justify-center text-muted-foreground transition-colors hover:bg-muted hover:text-foreground disabled:pointer-events-none disabled:opacity-40"
        >
          <ChevronUp className="size-3" />
        </button>
        <button
          type="button"
          tabIndex={-1}
          aria-label="Decrement"
          disabled={!canDecrement || atMin}
          onMouseDown={(event) => event.preventDefault()}
          onClick={() => handleStep(-1)}
          className="flex flex-1 items-center justify-center border-t border-input text-muted-foreground transition-colors hover:bg-muted hover:text-foreground disabled:pointer-events-none disabled:opacity-40"
        >
          <ChevronDown className="size-3" />
        </button>
      </span>
    </span>
  )
}

function toNumber(value: unknown): number | null {
  if (value === undefined || value === null || value === "") return null
  const parsed = Number(value)
  return Number.isNaN(parsed) ? null : parsed
}

export { Input }
