import * as React from "react";
import { Check } from "lucide-react";
import { cn } from "cn";

type CheckboxProps = Omit<React.ComponentProps<"input">, "type"> & {
  onCheckedChange?: (checked: boolean) => void;
};

function Checkbox({
  className,
  checked,
  onCheckedChange,
  onClick,
  ...props
}: CheckboxProps) {
  return (
    <span
      className={cn("relative inline-flex size-4 shrink-0 align-middle", className)}
    >
      <input
        type="checkbox"
        checked={checked}
        onChange={(event) => onCheckedChange?.(event.target.checked)}
        onClick={(event) => {
          event.stopPropagation();
          onClick?.(event);
        }}
        className="peer absolute inset-0 z-10 m-0 size-full cursor-pointer appearance-none rounded-none border-0 bg-transparent opacity-0 disabled:cursor-not-allowed"
        {...props}
      />
      <span
        aria-hidden="true"
        className="pointer-events-none flex size-4 items-center justify-center rounded-none border border-border bg-background text-primary-foreground transition-colors peer-checked:border-primary peer-checked:bg-primary peer-hover:border-ring peer-focus-visible:ring-1 peer-focus-visible:ring-ring/50 peer-disabled:opacity-50"
      >
        {checked && <Check className="size-3 stroke-[2.5]" />}
      </span>
    </span>
  );
}

export { Checkbox };
