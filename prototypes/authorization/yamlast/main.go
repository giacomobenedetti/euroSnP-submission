// Export source-located YAML; never execute repository code.
package main

import (
 "encoding/json"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "sort"
 "strings"

 "gopkg.in/yaml.v3"
)

type Node struct {
 Kind string `json:"kind"`
 Value string `json:"value,omitempty"`
 Line int `json:"line"`
 Map map[string]*Node `json:"map,omitempty"`
 Items []*Node `json:"items,omitempty"`
}
func convert(n *yaml.Node) (*Node,error) {
 if n.Anchor!="" || n.Kind==yaml.AliasNode {return nil,fmt.Errorf("anchors/aliases unsupported at %d",n.Line)}
 r:=&Node{Line:n.Line}
 switch n.Kind {
 case yaml.DocumentNode:
  if len(n.Content)!=1{return nil,fmt.Errorf("invalid document")};return convert(n.Content[0])
 case yaml.MappingNode:
  r.Kind="map";r.Map=map[string]*Node{}
  for i:=0;i<len(n.Content);i+=2 {
   k:=n.Content[i];if k.Kind!=yaml.ScalarNode || k.Value=="<<" {return nil,fmt.Errorf("unsupported key")}
   if _,ok:=r.Map[k.Value];ok{return nil,fmt.Errorf("duplicate key %s",k.Value)}
   v,e:=convert(n.Content[i+1]);if e!=nil{return nil,e};r.Map[k.Value]=v
  }
 case yaml.SequenceNode:
  r.Kind="sequence";for _,v:=range n.Content {c,e:=convert(v);if e!=nil{return nil,e};r.Items=append(r.Items,c)}
 case yaml.ScalarNode:r.Kind="scalar";r.Value=n.Value
 default:return nil,fmt.Errorf("unsupported YAML kind")
 }
 return r,nil
}
func main(){
 if len(os.Args)!=2 {panic("usage: yamlast SOURCE_ROOT")}
 root:=os.Args[1];dir:=filepath.Join(root,".github","workflows")
 for _,p:=range []string{filepath.Join(root,".github"),dir} {info,e:=os.Lstat(p);if e!=nil||info.Mode()&os.ModeSymlink!=0 {panic("unsafe workflow directory")}}
 entries,e:=os.ReadDir(dir);if e!=nil {panic(e)};if len(entries)>250{panic("entry limit")}
 files:=map[string]*Node{};diagnostics:=map[string]string{};names:=[]string{};total:=int64(0)
 for _,entry:=range entries {if strings.HasSuffix(entry.Name(),".yml")||strings.HasSuffix(entry.Name(),".yaml"){names=append(names,entry.Name())}}
 sort.Strings(names)
 for _,name:=range names {
  rel:=".github/workflows/"+name;path:=filepath.Join(dir,name)
  info,e:=os.Lstat(path);if e!=nil||!info.Mode().IsRegular()||info.Size()>2*1024*1024 {diagnostics[rel]="unsafe or oversized file";continue}
  total+=info.Size();if total>20*1024*1024 {panic("snapshot limit")}
  f,e:=os.Open(path);if e!=nil{panic(e)};dec:=yaml.NewDecoder(io.LimitReader(f,2*1024*1024+1));var n,extra yaml.Node
  e=dec.Decode(&n);if e==nil {e2:=dec.Decode(&extra);if e2!=io.EOF {e=fmt.Errorf("multiple documents or trailing parse error")}};f.Close()
  if e!=nil {diagnostics[rel]=e.Error();continue};v,e:=convert(&n);if e!=nil{diagnostics[rel]=e.Error();continue};files[rel]=v
 }
 if e:=json.NewEncoder(os.Stdout).Encode(map[string]any{"files":files,"diagnostics":diagnostics});e!=nil{panic(e)}
}
