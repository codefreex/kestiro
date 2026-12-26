import { EnvironmentBadge, RadioGroup } from "@kestiro/ui";
import type { AutomationLevel, Environment } from "../api/types";
import { automationLevels, environmentLabels, levelLabel } from "../lib/automation";

export interface AutomationLevelPickerProps {
  environment: Environment;
  value: AutomationLevel;
  maxLevel: AutomationLevel;
  onChange: (level: AutomationLevel) => void;
  disabled?: boolean;
}

/**
 * The five automation levels with the customer names of gap analysis section 7. Levels above the
 * environment's maximum stay visible, locked, with the reason in their description.
 *
 * Built from @kestiro/ui RadioGroup because the design system's AutonomyPicker offers three
 * modes ("Ask me first", "Act on safe changes", "Act and tell me") that do not match the five
 * levels or their names. Swap to AutonomyPicker once it supports them.
 */
export function AutomationLevelPicker({ environment, value, maxLevel, onChange, disabled }: AutomationLevelPickerProps) {
  const envName = environmentLabels[environment];
  const options = automationLevels.map((l) => {
    const locked = l.level > maxLevel;
    return {
      value: String(l.level),
      label: l.label,
      description: locked ? `${l.description} Locked: the most allowed in ${envName.toLowerCase()} is ${levelLabel(maxLevel)}.` : l.description,
      disabled: locked,
    };
  });
  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-label text-text-2">How much Kestiro can do in {envName.toLowerCase()}</span>
        <EnvironmentBadge environment={envName} production={environment === "production"} />
      </div>
      <RadioGroup
        aria-label={`Automation level for ${envName.toLowerCase()}`}
        options={options}
        value={String(value)}
        disabled={disabled}
        onValueChange={(v) => {
          const n = Number(v) as AutomationLevel;
          if (n <= maxLevel) onChange(n);
        }}
      />
      <p className="text-[11px] leading-[14px] text-text-2">Maximum allowed here: {levelLabel(maxLevel)}.</p>
    </div>
  );
}

