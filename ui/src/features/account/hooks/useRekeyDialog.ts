import { useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useEffect, useRef, useState } from "react";
import { BackendError, type EmergencyKit } from "@/lib/backend";
import { normalizeSecretKey } from "@/lib/secret-key";
import { type RekeyReport, usePrepareRekey, useRekey } from "../api/account";
import { useRekeyedStore } from "../stores/rekeyed";

type Step = "prepare" | "kit" | "confirm" | "resume";

export function useRekeyDialog() {
  const client = useQueryClient();
  const prepare = usePrepareRekey();
  const rekey = useRekey();
  const setRekeyed = useRekeyedStore((s) => s.setRekeyed);
  const [open, setOpen] = useState(false);
  const [step, setStep] = useState<Step>("prepare");
  const kit = useRef<EmergencyKit | null>(null);
  const request = useRef(0);
  const [report, setReport] = useState<RekeyReport | null>(null);
  const pending = prepare.pending || rekey.pending;

  useEffect(() => {
    function hide() {
      request.current++;
      if (!kit.current) return;
      kit.current = null;
      setStep("prepare");
    }
    window.addEventListener("blur", hide);
    return () => {
      window.removeEventListener("blur", hide);
      request.current++;
      kit.current = null;
    };
  }, []);

  function changeStep(next: Step) {
    kit.current = null;
    prepare.clearError();
    rekey.clearError();
    setStep(next);
  }

  function close() {
    changeStep("prepare");
    setReport(null);
    setOpen(false);
    void client.invalidateQueries();
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const data = new FormData(event.currentTarget);
    event.currentTarget.reset();
    const password = String(data.get("password"));
    if (step === "prepare") {
      const id = ++request.current;
      const result = await prepare.run(password);
      if (id !== request.current) return;
      if (result.ok) {
        kit.current = result.value;
        setStep("kit");
      } else if (result.error instanceof BackendError && result.error.code === "rekeyed") {
        setRekeyed(true);
        close();
      }
      return;
    }
    const saved = normalizeSecretKey(String(data.get("saved")));
    const old = step === "resume" ? normalizeSecretKey(String(data.get("old"))) : null;
    const result = await rekey.run(password, saved, old);
    if (result.ok) {
      setReport(result.value);
      void client.invalidateQueries();
    } else if (step === "confirm") {
      setStep("prepare");
    }
  }

  return {
    open,
    setOpen,
    step,
    changeStep,
    kit: kit.current,
    report,
    pending,
    error: prepare.error ?? rekey.error,
    close,
    submit,
  };
}
