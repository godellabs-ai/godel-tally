"use client";

import { Eye, EyeOff } from "lucide-react";
import { useId, useState, type ComponentProps } from "react";

import { cn } from "@/lib/utils";

type PasswordFieldProps = Omit<ComponentProps<"input">, "type"> & { label: string };

export function PasswordField({ label, id, className, ...props }: PasswordFieldProps) {
  const generatedId = useId();
  const inputId = id ?? generatedId;
  const [visible, setVisible] = useState(false);
  const action = `${visible ? "Hide" : "Show"} ${label.toLowerCase()}`;

  return <div>
    <label htmlFor={inputId} className="block text-sm font-medium">{label}</label>
    <div className="relative mt-1">
      <input
        {...props}
        id={inputId}
        type={visible ? "text" : "password"}
        autoCapitalize="none"
        spellCheck={false}
        className={cn("w-full rounded-md border border-border bg-background p-2 pr-11", className)}
      />
      <button
        type="button"
        aria-label={action}
        aria-controls={inputId}
        aria-pressed={visible}
        title={action}
        disabled={props.disabled}
        onClick={() => setVisible(current => !current)}
        className="absolute inset-y-0 right-0 flex w-10 items-center justify-center rounded-r-md text-muted-foreground hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary disabled:opacity-50"
      >
        {visible ? <EyeOff aria-hidden="true" className="size-4" /> : <Eye aria-hidden="true" className="size-4" />}
      </button>
    </div>
  </div>;
}
