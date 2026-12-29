import { Check } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";

export type UsageOption = {
  value: string;
  label: string;
  description?: string;
};

type Props = {
  label: string;
  options: UsageOption[];
  value: string[];
  onChange: (next: string[]) => void;
  kind: "key" | "extended";
  hint?: string;
};

export function UsageSelector({
  label,
  options,
  value,
  onChange,
  kind,
  hint,
}: Props) {
  const toggle = (option: string) => {
    const selected = value.includes(option);

    if (kind === "extended") {
      if (option === "any") {
        onChange(selected ? [] : ["any"]);
        return;
      }
      if (selected) {
        onChange(value.filter((item) => item !== option));
        return;
      }
      onChange([...value.filter((item) => item !== "any"), option]);
      return;
    }

    if (selected) {
      const next = value.filter((item) => item !== option);
      // key-agreement is required by encipher-only and decipher-only.
      if (option === "key-agreement") {
        onChange(
          next.filter(
            (item) => item !== "encipher-only" && item !== "decipher-only",
          ),
        );
      } else {
        onChange(next);
      }
      return;
    }

    const next = [...value, option];
    if (option === "encipher-only" || option === "decipher-only") {
      if (!next.includes("key-agreement")) next.push("key-agreement");
    }
    onChange(next);
  };

  return (
    <div className="grid gap-1.5">
      <div className="flex items-center justify-between gap-2">
        <Label>{label}</Label>
        <span className="text-[10px] text-muted-foreground">
          {value.length === 0 ? "default" : `${value.length} selected`}
        </span>
      </div>
      <div className="flex flex-wrap gap-1.5 border border-border p-2.5">
        {options.map((option) => {
          const selected = value.includes(option.value);
          return (
            <Button
              key={option.value}
              type="button"
              size="xs"
              variant={selected ? "default" : "outline"}
              title={option.description}
              aria-pressed={selected}
              onClick={() => toggle(option.value)}
            >
              {selected && <Check />}
              {option.label}
            </Button>
          );
        })}
      </div>
      {hint && <p className="text-[10px] text-muted-foreground">{hint}</p>}
    </div>
  );
}
