"use client";
import { Suspense } from "react";
import { ConnectorOverview } from "@/components/agent-map/connector-overview";
import { LoadingState } from "@/components/loading-state";

export default function OverviewPage() { return <Suspense fallback={<LoadingState/>}><ConnectorOverview/></Suspense>; }
