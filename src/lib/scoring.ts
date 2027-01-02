import type {
  BenchmarkScenario,
  RecommendMode,
} from "../types/dns";

export interface RecommendModeOption {
  id: RecommendMode;
  label: string;
  hint: string;
  suggestedScenario?: BenchmarkScenario;
}

export const RECOMMEND_MODE_OPTIONS: RecommendModeOption[] = [
  {
    id: "balanced",
    label: "综合最佳",
    hint: "延迟 25% · 成功率 30% · CDN 25% · 抖动 10% · 稳定 10%",
    suggestedScenario: "cn",
  },
  {
    id: "gaming",
    label: "游戏模式",
    hint: "优先低抖动 (25%) 与高成功率 (30%)",
    suggestedScenario: "gaming",
  },
  {
    id: "video",
    label: "视频模式",
    hint: "优先 CDN 节点质量 (40%) 与稳定性",
    suggestedScenario: "streaming",
  },
  {
    id: "dev",
    label: "开发模式",
    hint: "重点验证 GitHub / npm / Docker 与低污染",
    suggestedScenario: "dev",
  },
  {
    id: "privacy",
    label: "隐私模式",
    hint: "仅推荐 DoH / DoT / DoQ 加密节点",
    suggestedScenario: "pollution",
  },
];
