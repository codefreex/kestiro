// @kestiro/ui: Kestiro design system components.
// Styles: `@import "@kestiro/ui/styles.css";` after `@import "tailwindcss";` in the app's CSS.

export { cn } from "./lib/cn";
export {
  useDelayedFlag,
  useMediaQuery,
  useReducedMotion,
  useControllableState,
  useCountdown,
  formatDuration,
  describeDuration,
} from "./lib/hooks";
export {
  ShortcutProvider,
  ShortcutRegistry,
  useShortcut,
  useShortcutDocs,
  useShortcutList,
  useShortcutRegistry,
  formatShortcut,
  parseShortcut,
  shortcutKeyCaps,
  isMac,
  type ShortcutDefinition,
  type ShortcutInfo,
} from "./lib/shortcuts";
export { PHONE_BAR_HEIGHT, PhoneBarContext, usePhoneBar } from "./lib/phoneBar";
export { useHoldToConfirm, type HoldToConfirm, type HoldToConfirmOptions } from "./lib/hold";
export { usePersistentState, usePins, MAX_PINS, type Pin } from "./lib/persist";

export {
  ThemeProvider,
  useTheme,
  useOptionalTheme,
  themeInitScript,
  THEME_STORAGE_KEY,
  type ThemePreference,
  type ThemeContextValue,
  type ThemeProviderProps,
} from "./theme/ThemeProvider";

export { KestiroLogo, KestiroMark, KestiroGlyph, KestiroWordmark, type KestiroLogoProps } from "./brand/Logo";

export { Button, buttonVariants, type ButtonProps, type ButtonVariant, type ButtonSize } from "./components/Button/Button";
export { IconButton, type IconButtonProps } from "./components/IconButton/IconButton";
export { Spinner, type SpinnerProps } from "./components/Spinner/Spinner";
export { Kbd, ShortcutKeys, type KbdProps, type ShortcutKeysProps } from "./components/Kbd/Kbd";
export { VisuallyHidden } from "./components/VisuallyHidden/VisuallyHidden";
export { Tooltip, TooltipProvider, type TooltipProps } from "./components/Tooltip/Tooltip";

export { Field, Label, useFieldControl, type FieldProps, type LabelProps } from "./components/Field/Field";
export { Input, type InputProps } from "./components/Input/Input";
export { Textarea, type TextareaProps } from "./components/Textarea/Textarea";
export { Select, type SelectProps, type SelectOption } from "./components/Select/Select";
export { Checkbox, type CheckboxProps } from "./components/Checkbox/Checkbox";
export { Switch, type SwitchProps } from "./components/Switch/Switch";
export { RadioGroup, type RadioGroupProps, type RadioOption } from "./components/RadioGroup/RadioGroup";

export { Badge, EnvironmentBadge, badgeToneTokens, capCount, type BadgeProps, type BadgeTone } from "./components/Badge/Badge";
export { SeverityBadge, SeverityShape, severityLabels, type Severity, type SeverityBadgeProps } from "./components/SeverityBadge/SeverityBadge";
export { ProofLabel, ProofShape, proofLabels, proofDescriptions, type Proof, type ProofLabelProps } from "./components/ProofLabel/ProofLabel";
export { StatusPill, statusLabels, type Status, type StatusPillProps } from "./components/StatusPill/StatusPill";

export { Card, CardHeader, CardFooter, type CardProps, type CardHeaderProps } from "./components/Card/Card";
export { Tabs, type TabsProps, type TabItem } from "./components/Tabs/Tabs";
export { Dialog, DialogClose, type DialogProps } from "./components/Dialog/Dialog";
export { ConfirmDialog, type ConfirmDialogProps } from "./components/ConfirmDialog/ConfirmDialog";
export { Sheet, Drawer, type SheetProps, type DrawerProps } from "./components/Sheet/Sheet";
export { DropdownMenu, type DropdownMenuProps, type DropdownMenuEntry } from "./components/DropdownMenu/DropdownMenu";
export { ToastProvider, useToast, UNDO_WINDOW_MS, type ToastOptions, type ToastProviderProps } from "./components/Toast/Toast";

export { Banner, type BannerProps } from "./components/Banner/Banner";
export { EmptyState, type EmptyStateProps } from "./components/EmptyState/EmptyState";
export { ErrorState, type ErrorStateProps } from "./components/ErrorState/ErrorState";
export { LoadingState, type LoadingStateProps } from "./components/LoadingState/LoadingState";
export { Skeleton, SkeletonText, SkeletonTable, type SkeletonProps } from "./components/Skeleton/Skeleton";
export { OfflineBanner, useOnlineStatus, type OfflineBannerProps } from "./components/OfflineBanner/OfflineBanner";
export { PermissionGate, ReadOnlyBanner, type PermissionGateProps } from "./components/PermissionGate/PermissionGate";

export { DataTable, type DataTableProps, type DataTableColumn, type SortState, type SortDirection } from "./components/DataTable/DataTable";
export {
  FilterBar,
  parseFilterQuery,
  serializeFilters,
  type FilterBarProps,
  type Filter,
  type FilterOperator,
  type SavedView,
} from "./components/FilterBar/FilterBar";
export { CommandPalette, scopePrefixes, type CommandPaletteProps, type CommandItem, type CommandScope } from "./components/CommandPalette/CommandPalette";
export { ShortcutHelp, type ShortcutHelpProps } from "./components/ShortcutHelp/ShortcutHelp";

export { KillSwitch, type KillSwitchProps, type KillSwitchResult, type KillSwitchState } from "./components/KillSwitch/KillSwitch";
export { ResumeAgentsDialog, type ResumeAgentsDialogProps } from "./components/KillSwitch/ResumeAgentsDialog";
export {
  StopAgentsButton,
  StopAgentsDialog,
  StopAgentsPlacementContext,
  STOP_AGENTS_CHORD,
  STOP_AGENTS_COMMAND,
  stoppedText,
  type StopAgentsButtonProps,
  type StopAgentsDialogProps,
  type StopAgentsPlacement,
} from "./components/StopAgentsButton/StopAgentsButton";
export { ResizablePanes, type ResizablePanesProps } from "./components/ResizablePanes/ResizablePanes";
export {
  GlyphAllClear,
  GlyphListening,
  GlyphLinkLost,
  useOnScreen,
  type GlyphProps,
  type GlyphListeningProps,
  type GlyphLinkLostProps,
} from "./components/Glyph/Glyph";
export { ApprovalCard, type ApprovalCardProps, type ApprovalState } from "./components/ApprovalCard/ApprovalCard";
export { AutonomyPicker, autonomyModes, type AutonomyPickerProps, type AutonomyMode } from "./components/AutonomyPicker/AutonomyPicker";
export {
  DiffViewer,
  parseUnifiedDiff,
  wordDiff,
  type DiffViewerProps,
  type ParsedDiff,
  type DiffHunk,
  type DiffLine,
} from "./components/DiffViewer/DiffViewer";
export { CodeBlock, CopyButton, copyText, type CodeBlockProps, type CopyButtonProps } from "./components/CodeBlock/CodeBlock";
export { SignalField } from "./components/SignalField/SignalField";

export { AppShell, type AppShellProps, type NavItem, type NavGroup, type AppShellLayout } from "./components/AppShell/AppShell";
export { AuthFrame, type AuthFrameProps } from "./components/AuthFrame/AuthFrame";
export { ThemeToggle } from "./components/ThemeToggle/ThemeToggle";
export { PageHeader, type PageHeaderProps } from "./components/PageHeader/PageHeader";
export { Breadcrumbs, type BreadcrumbsProps, type Crumb } from "./components/Breadcrumbs/Breadcrumbs";
export { Stat, type StatProps } from "./components/Stat/Stat";
export { Avatar, initials, type AvatarProps } from "./components/Avatar/Avatar";
export { Pagination, type PaginationProps } from "./components/Pagination/Pagination";
export { Stepper, type StepperProps, type Step } from "./components/Stepper/Stepper";
export { PlanCard, BillingPeriodToggle, type PlanCardProps, type PlanFeature, type BillingPeriod, type BillingPeriodToggleProps } from "./components/PlanCard/PlanCard";
export { UsageMeter, type UsageMeterProps } from "./components/UsageMeter/UsageMeter";
