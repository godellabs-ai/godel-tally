"use client";

import { Select, type SelectOption } from "@/components/ui/select";

export type DropdownOption = SelectOption;

interface SearchableDropdownProps {
  options: DropdownOption[];
  value: string;
  onChange: (value: string) => void;
  /** Shown when nothing is chosen; also the field's accessible name. */
  placeholder?: string;
  className?: string;
  disabled?: boolean;
  /** Always show the search box (the default is to show it only for long lists). */
  showSearch?: boolean;
}

/** A label-less single-choice dropdown for tables and registries. A thin wrapper over the shared `Select`. */
export function SearchableDropdown({ options, value, onChange, placeholder = "Select option…", className, disabled, showSearch }: SearchableDropdownProps) {
  return <Select hideLabel label={placeholder} placeholder={placeholder} options={options} value={value} onChange={onChange} disabled={disabled}
    searchAbove={showSearch ? 0 : undefined} className={className ?? "w-full"} neutral={options[0]?.value}/>;
}
